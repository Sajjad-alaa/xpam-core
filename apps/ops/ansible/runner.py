import json
import os
import shutil
import uuid

from django.conf import settings
from django.utils._os import safe_join

from common.utils import is_macos
from common.utils.yml import sanitize_ansible_inventory_json, sanitize_ansible_playbook

from ..utils import get_ansible_log_verbosity
from .callback import DefaultCallback
from .docker import (
    docker_extravars,
    docker_isolation_kwargs,
    ensure_ansible_docker_image,
    prepare_isolated_ansible_runtime,
    stage_inventory_for_docker,
    use_ansible_docker_isolation,
)
from .exception import CommandInBlackListException
from .interface import interface
from .utils import escape_jinja2_syntax

__all__ = [
    'AdHocRunner', 'PlaybookRunner', 'SuperPlaybookRunner', 'UploadFileRunner',
    'escape_jinja2_syntax', 'neutralize_jinja2_syntax', 'clean_upload_dest', 'check_user_project',
    'UserPlaybookRefused',
]


def neutralize_jinja2_syntax(value):
    """Treat user-supplied Ansible args as data, not templates."""
    if not isinstance(value, str):
        return value
    return value.replace('{{', '{ {').replace('{%', '{ %')


class UserPlaybookRefused(Exception):
    pass


# XPAM: what a playbook written by a user may contain. Python that runs on this side (plugins, a configuration that
# names plugins, collections) is refused; modules (library/, module_utils/) run on the targets and may come with it.
PLUGIN_DIR_SUFFIX = '_plugins'
REFUSED_NAMES = {'ansible.cfg', 'collections', 'ansible_collections', 'plugins'}
TARGET_CODE_DIRS = {'library', 'module_utils'}


def check_user_project(project_dir):
    problems = []
    for root, dirs, files in os.walk(project_dir):
        rel = os.path.relpath(root, project_dir)
        parts = [] if rel == '.' else rel.split(os.sep)
        for name in list(dirs) + list(files):
            path = os.path.join(root, name)
            shown = os.path.join(*(parts + [name]))
            if os.path.islink(path):
                problems.append(shown + ' (a link)')
            elif name in REFUSED_NAMES or name.endswith(PLUGIN_DIR_SUFFIX):
                problems.append(shown)
            elif name.endswith(('.py', '.pyc', '.so')) and not TARGET_CODE_DIRS.intersection(parts):
                problems.append(shown)
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
    if problems:
        raise UserPlaybookRefused(
            'The playbook contains code that would run on the XPAM server, which is not allowed: '
            + ', '.join(sorted(problems)[:10]))


def runner_env(project_dir, remote):
    # (the Ansible limits of a user's job allow reading files of this folder only, except its secret parts)
    return {'XPAM_JOB_DIR': project_dir}


def clean_upload_dest(dest_path):
    """
    XPAM: the folder a file upload goes to is the user's text and ends up in Ansible's module arguments, which Ansible
    renders as a template on this server: template syntax there ran with the server's rights, and a space started a
    new module option (another source folder: any folder of this server). Only a plain path is accepted.
    """
    dest_path = str(dest_path or '/')
    if any(mark in dest_path for mark in ('{{', '{%', '{#', '}}', '%}', '#}')) \
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in dest_path):
        raise ValueError('Invalid destination path')
    return dest_path


class AdHocRunner:
    cmd_modules_choices = ('shell', 'raw', 'command', 'script', 'win_shell')
    need_local_connection_modules_choices = ("mysql", "postgresql", "sqlserver", "huawei", "network_commands")

    def __init__(self, inventory, job_module, module, module_args='', pattern='*', project_dir='/tmp/', extra_vars=None,
                 dry_run=False, timeout=-1, remote=False):
        if extra_vars is None:
            extra_vars = {}
        self.id = uuid.uuid4()
        self.inventory = inventory
        self.pattern = pattern
        self.module = module
        self.job_module = job_module
        self.module_args = module_args
        self.project_dir = project_dir
        self.cb = DefaultCallback()
        self.runner = None
        self.extra_vars = extra_vars
        self.dry_run = dry_run
        self.timeout = timeout
        self.remote = remote
        self.envs = runner_env(project_dir, remote)

    def check_module(self):
        if self.module not in self.cmd_modules_choices:
            return
        command = self.module_args
        if command and set(command.split()).intersection(set(settings.SECURITY_COMMAND_BLACKLIST)):
            raise CommandInBlackListException(
                "Command is rejected by black list: {}".format(self.module_args))

    def set_local_connection(self):
        if self.job_module in self.need_local_connection_modules_choices:
            self.envs.update({"ANSIBLE_SUPER_MODE": "1"})

    def run(self, verbosity=0, **kwargs):
        self.check_module()
        self.set_local_connection()
        verbosity = get_ansible_log_verbosity(verbosity)

        if not os.path.exists(self.project_dir):
            os.makedirs(self.project_dir, 0o755, exist_ok=True)
        private_env = safe_join(self.project_dir, 'env')
        if os.path.exists(private_env):
            shutil.rmtree(private_env)

        self.envs.update(prepare_isolated_ansible_runtime(self.project_dir))

        run_kwargs = {
            'timeout': self.timeout if self.timeout > 0 else None,
            'extravars': docker_extravars(self.extra_vars),
            'envvars': self.envs,
            'host_pattern': self.pattern,
            'private_data_dir': self.project_dir,
            'inventory': self.inventory,
            'module': self.module,
            'module_args': self.module_args,
            'verbosity': verbosity,
            'event_handler': self.cb.event_handler,
            'status_handler': self.cb.status_handler,
            **kwargs,
        }
        if self.remote:
            run_kwargs['remote'] = True
        elif use_ansible_docker_isolation():
            run_kwargs.update(docker_isolation_kwargs(self.project_dir))
            ensure_ansible_docker_image()
        interface.run(**run_kwargs)
        return self.cb


class PlaybookRunner:
    def __init__(
            self, inventory, playbook, project_dir='/tmp/', callback=None, extra_vars=None,
            safety_mode=None, inventory_safety=None, user_job=False, remote=False, generated=False,
    ):

        self.id = uuid.uuid4()
        self.inventory = inventory
        self.playbook = playbook
        self.project_dir = project_dir
        if not callback:
            callback = DefaultCallback()
        self.cb = callback
        self.isolate = True
        self.envs = {}
        if extra_vars is None:
            extra_vars = {}
        self.extra_vars = extra_vars
        self.safety_mode = safety_mode
        self.inventory_safety = inventory_safety
        # XPAM: a playbook written by a user runs only on the runner service, and only without code for this side
        self.user_job = user_job
        self.remote = remote
        # (a playbook XPAM writes for a user's job, e.g. a script run: the user's content is data for the targets,
        #  so it may also run here when there is no runner; the limits of a user's run still apply)
        self.generated = generated
        if generated:
            self.isolate = False
        if user_job:
            self.envs.update(runner_env(project_dir, remote))

    def copy_playbook(self):
        entry = os.path.basename(self.playbook)
        playbook_dir = os.path.dirname(self.playbook)
        project_playbook_dir = os.path.join(self.project_dir, "project")
        if os.path.realpath(playbook_dir) != os.path.realpath(project_playbook_dir):
            shutil.copytree(playbook_dir, project_playbook_dir, dirs_exist_ok=True)
        self.playbook = entry

    def prepare_safe_inputs(self):
        # Security anchor:
        # For system-generated Ansible inputs that may contain user-controlled values,
        # callers should explicitly enable safety_mode / inventory_safety so the runner
        # sanitizes the task-private playbook / inventory before Ansible runs.
        # This is intended for system-generated inputs whose values should be treated as
        # literal data, not for arbitrary user-authored playbooks or execution logic.
        if self.safety_mode == "playbook_unsafe":
            project_playbook = os.path.join(self.project_dir, "project", self.playbook)
            sanitize_ansible_playbook(project_playbook, project_playbook)
            os.chmod(project_playbook, 0o600)

        if self.inventory_safety == "json_escape":
            sanitize_ansible_inventory_json(self.inventory, self.inventory)
            os.chmod(self.inventory, 0o600)
    @property
    def playbook_project_dir(self):
        return os.path.join(self.project_dir, 'project')

    def run(self, verbosity=0, **kwargs):
        if self.user_job and not self.remote and not self.generated:
            raise UserPlaybookRefused(
                'Playbooks written by users run only on the runner service, which is not available')
        if not os.path.exists(self.project_dir):
            os.makedirs(self.project_dir, mode=0o755)
        self.copy_playbook()
        self.prepare_safe_inputs()
        if self.user_job and not self.generated:
            check_user_project(self.playbook_project_dir)

        verbosity = get_ansible_log_verbosity(verbosity)
        private_env = safe_join(self.project_dir, 'env')
        if os.path.exists(private_env):
            shutil.rmtree(private_env)

        self.envs.update(prepare_isolated_ansible_runtime(self.project_dir))
        inventory = stage_inventory_for_docker(self.project_dir, self.inventory)

        kwargs = dict(kwargs)
        if self.remote:
            kwargs['remote'] = True
        elif use_ansible_docker_isolation():
            kwargs.update(docker_isolation_kwargs(self.project_dir))
            ensure_ansible_docker_image()
        elif self.isolate and not is_macos():
            kwargs['process_isolation'] = True
            kwargs['process_isolation_executable'] = 'bwrap'

        try:
            interface.run(
                private_data_dir=self.project_dir,
                inventory=inventory,
                playbook=self.playbook,
                verbosity=verbosity,
                event_handler=self.cb.event_handler,
                status_handler=self.cb.status_handler,
                # Docker EE workdir must be the staged playbook dir (not private_data_dir root).
                host_cwd=self.playbook_project_dir,
                envvars=self.envs,
                extravars=docker_extravars(self.extra_vars),
                **kwargs
            )
        finally:
            close_callback = getattr(self.cb, 'close', None)
            if close_callback:
                close_callback()
        return self.cb


class SuperPlaybookRunner(PlaybookRunner):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.envs = {"ANSIBLE_SUPER_MODE": "1"}
        self.isolate = False

    def run(self, *args, **kwargs):
        # Automation tasks report their own user-oriented progress. Suppress
        # Ansible's raw PLAY/TASK/RECAP stream unless an administrator has
        # explicitly enabled Ansible debugging.
        kwargs.setdefault('quiet', not settings.DEBUG_ANSIBLE)
        return super().run(*args, **kwargs)


class UploadFileRunner:
    UPLOAD_STAGING_DIR = 'upload'

    def __init__(self, inventory, project_dir, job_id, dest_path, callback=None, remote=False):
        self.id = uuid.uuid4()
        self.inventory = inventory
        self.project_dir = project_dir
        self.cb = DefaultCallback()
        self.remote = remote
        self.envs = runner_env(project_dir, remote)
        upload_file_dir = safe_join(settings.SHARE_DIR, 'job_upload_file')
        self.share_src_dir = safe_join(upload_file_dir, str(job_id))
        self.dest_path = safe_join("/tmp", clean_upload_dest(dest_path))

    def stage_upload_files(self):
        """Copy uploads into private_data_dir so Docker EE can read src for copy."""
        if not os.path.isdir(self.share_src_dir):
            raise FileNotFoundError(f'Upload source directory not found: {self.share_src_dir}')
        staged_dir = os.path.join(self.project_dir, self.UPLOAD_STAGING_DIR)
        if os.path.exists(staged_dir):
            shutil.rmtree(staged_dir)
        shutil.copytree(self.share_src_dir, staged_dir)
        return staged_dir

    def run(self, verbosity=0, **kwargs):
        if not os.path.exists(self.project_dir):
            os.makedirs(self.project_dir, mode=0o755, exist_ok=True)

        self.envs.update(prepare_isolated_ansible_runtime(self.project_dir))
        src_path = self.stage_upload_files()

        verbosity = get_ansible_log_verbosity(verbosity)
        run_kwargs = {
            'private_data_dir': self.project_dir,
            'host_pattern': "*",
            'inventory': self.inventory,
            'module': 'copy',
            # XPAM: as JSON, so the destination (the user's text) is one value and never further module options
            'module_args': json.dumps({'src': f'{src_path}/', 'dest': f'{self.dest_path}/'}),
            'verbosity': verbosity,
            'event_handler': self.cb.event_handler,
            'status_handler': self.cb.status_handler,
            'container_workdir': self.project_dir,
            'envvars': self.envs,
            **kwargs,
        }
        if self.remote:
            run_kwargs['remote'] = True
        elif use_ansible_docker_isolation():
            run_kwargs.update(docker_isolation_kwargs(self.project_dir))
            ensure_ansible_docker_image()
        interface.run(**run_kwargs)
        try:
            shutil.rmtree(self.share_src_dir)
        except OSError as e:
            print(f"del upload tmp dir {self.share_src_dir} failed! {e}")
        return self.cb
