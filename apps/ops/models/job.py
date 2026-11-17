import json
import logging
import os
import re
import uuid
from collections import defaultdict
from datetime import timedelta, datetime
from functools import cached_property, partial

from celery import current_task
from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

__all__ = ["Job", "JobExecution", "JMSPermedInventory"]

from simple_history.models import HistoricalRecords

from accounts.models import Account
from acls.models import CommandFilterACL, DataMaskingRule
from assets.const import Protocol
from assets.automations.base.manager import SSHTunnelManager
from common.db.encoder import ModelJSONFieldEncoder
from ops.ansible import (
    JMSInventory, AdHocRunner, PlaybookRunner, TaskLogCallback, UploadFileRunner,
)

"""stop all ssh child processes of the given ansible process pid."""
from ops.ansible.exception import CommandInBlackListException
from ops.ansible.utils import escape_jinja2_syntax
from ops.ansible.runners.remote import STOP_FILE, runner_enabled
from ops.const import HostResult
from ops.hostresults import HostResultCallback, prepare_hosts, finish_hosts, mask
from ops.models.script import PARAM_NAME
from common.db.fields import EncryptTextField
from ops.mixin import PeriodTaskModelMixin
from ops.variables import *
from ops.const import Types, RunasPolicies, JobStatus, JobModules
from ops.utils import merge_nodes_and_assets
from orgs.mixins.models import JMSOrgBaseModel
from perms.const import ActionChoices
from perms.utils.asset_perm import PermAssetDetailUtil
from perms.utils import UserPermAssetUtil
from terminal.notifications import CommandExecutionAlert
from terminal.notifications import CommandWarningMessage
from terminal.const import RiskLevelChoices


def check_upload_permission(host, *, user, asset, account, **kwargs):
    if host.get('error'):
        return host

    protocols_required = {Protocol.ssh, Protocol.sftp, Protocol.winrm}
    protocols = set(asset.protocols.values_list('name', flat=True))
    if not protocols.intersection(protocols_required):
        host['error'] = _(
            'Asset ({asset}) must have at least one of the following protocols added: SSH, SFTP, or WinRM'
        ).format(asset=asset.name)
        return host

    util = PermAssetDetailUtil(user, asset)
    if not util.check_perm_protocols(protocols_required):
        host['error'] = _(
            'Asset ({asset}) authorization is missing SSH, SFTP, or WinRM protocol'
        ).format(asset=asset.name)
    elif not util.check_perm_actions(account.username, [ActionChoices.upload.value]):
        host['error'] = _(
            'Asset ({asset}) authorization lacks upload permissions'
        ).format(asset=asset.name)
    return host


class JMSPermedInventory(JMSInventory):
    def __init__(self,
                 assets,
                 nodes,
                 account_policy='privileged_first',
                 account_prefer='root,Administrator',
                 module=None,
                 host_callback=None,
                 user=None):
        assets = merge_nodes_and_assets(list(nodes), list(assets), user)
        super().__init__(assets, account_policy, account_prefer, host_callback, exclude_localhost=True)
        self.user = user
        self.module = module
        self.assets_accounts_mapper = self.get_assets_accounts_mapper()

    def make_account_vars(self, host, asset, account, automation, protocol, platform, gateway, path_dir,
                          ansible_config):
        if not account:
            host['error'] = _("No account available")
            return host

        protocol_supported_modules_mapping = {
            'mysql': ['mysql'],
            'mariadb': ['mysql'],
            'postgresql': ['postgresql'],
            'sqlserver': ['sqlserver'],
            'ssh': ['shell', 'python', 'win_shell', 'raw', 'huawei', 'network_commands'],
            'winrm': ['win_shell', 'shell'],
        }

        if self.module not in protocol_supported_modules_mapping.get(protocol.name, []):
            host['error'] = _("Module {} is not suitable for this asset").format(self.module)
            return host

        if protocol.name in ('mariadb', 'mysql', 'postgresql', 'sqlserver'):
            host['login_host'] = asset.address
            host['login_port'] = protocol.port
            host['login_user'] = account.username
            # (templated by Ansible with full rights: kept literal)
            host['login_password'] = escape_jinja2_syntax(account.secret)
            host['login_db'] = asset.spec_info.get('db_name', '')
            host['ansible_python_interpreter'] = '{{ local_python_interpreter }}'
            if gateway:
                host['jms_gateway'] = {
                    'address': gateway.address, 'port': gateway.port,
                    'username': gateway.username, 'secret': gateway.password,
                    'private_key_path': gateway.private_key_path
                }
                host['jms_asset']['port'] = protocol.port
            return host
        if self.module == 'network_commands':
            # XPAM Automation library: device commands run here (XPAM's device drivers), signed in as the account
            host['ansible_connection'] = 'local'
            host['ansible_python_interpreter'] = '{{ local_python_interpreter }}'
            host['login_host'] = asset.address
            host['login_port'] = protocol.port
            host['login_user'] = account.username
            host['login_secret_type'] = account.secret_type
            host['login_password'] = escape_jinja2_syntax(account.secret) if account.secret_type == 'password' else ''
            host['login_private_key_path'] = account.get_private_key_path(path_dir) or ''
            host['device_platform'] = escape_jinja2_syntax(platform.name) if platform else ''
            if gateway:
                host['jms_gateway'] = {
                    'address': gateway.address, 'port': gateway.port,
                    'username': gateway.username, 'secret': gateway.password,
                    'private_key_path': gateway.private_key_path
                }
                host['jms_asset']['port'] = protocol.port
            return host
        return super().make_account_vars(host, asset, account, automation, protocol, platform, gateway, path_dir,
                                         ansible_config)

    def get_asset_sorted_accounts(self, asset):
        accounts = self.assets_accounts_mapper.get(asset.id, [])
        accounts_sorted = self.sorted_accounts(accounts)
        return list(accounts_sorted)

    def get_assets_accounts_mapper(self):
        """
        The accounts the user may run jobs with on each asset: the same rules as connecting
        (PermAssetDetailUtil), so just-in-time accounts of other users are never usable here and a
        zero-standing-privilege rule ("jit_only") leaves no standing account to run as.
        """
        mapper = defaultdict(set)
        for asset in self.assets.all():
            permed = PermAssetDetailUtil(self.user, asset).get_permed_accounts_for_user()
            ids = {a.id for a in permed if not a.username.startswith('@') and getattr(a, 'id', None)}
            if not ids:
                continue
            for account in Account.objects.filter(asset=asset, id__in=ids).exclude(source='jit'):
                mapper[asset.id].add(account)
        return mapper


class JobHistoricalRecords(HistoricalRecords):
    def create_history_model(self, model, inherited):
        history_model = super().create_history_model(model, inherited)
        history_model.__module__ = model.__module__
        return history_model


class Job(JMSOrgBaseModel, PeriodTaskModelMixin):
    name = models.CharField(max_length=128, null=True, verbose_name=_('Name'))
    instant = models.BooleanField(default=False)
    args = models.TextField(max_length=65536, default='', verbose_name=_('Args'), null=True, blank=True)
    module = models.CharField(max_length=128, choices=JobModules.choices, default=JobModules.shell,
                              verbose_name=_('Module'), null=True)
    chdir = models.CharField(default="", max_length=1024, verbose_name=_('Run dir'), null=True, blank=True)
    timeout = models.IntegerField(default=-1, verbose_name=_('Timeout (Seconds)'))
    playbook = models.ForeignKey('ops.Playbook', verbose_name=_("Playbook"), null=True, on_delete=models.SET_NULL)
    # XPAM Automation: the script a script job runs (its version and parameters are in args)
    script = models.ForeignKey('ops.Script', verbose_name=_("Script"), null=True, blank=True, on_delete=models.SET_NULL)
    type = models.CharField(max_length=128, choices=Types.choices, default=Types.adhoc, verbose_name=_("Type"))
    creator = models.ForeignKey('users.User', verbose_name=_("Creator"), on_delete=models.SET_NULL, null=True)
    assets = models.ManyToManyField('assets.Asset', blank=True, verbose_name=_("Assets"))
    nodes = models.ManyToManyField('assets.Node', blank=True, verbose_name=_("Node"))
    use_parameter_define = models.BooleanField(default=False, verbose_name=(_('Use Parameter Define')))
    parameters_define = models.JSONField(default=dict, verbose_name=_('Parameters define'))
    periodic_variable = models.JSONField(default=dict, verbose_name=_('Periodic variable'))
    runas = models.CharField(max_length=128, default='root', verbose_name=_('Run as'))
    runas_policy = models.CharField(max_length=128, choices=RunasPolicies.choices, default=RunasPolicies.skip,
                                    verbose_name=_('Run as policy'))
    comment = models.CharField(max_length=1024, default='', verbose_name=_('Comment'), null=True, blank=True)
    version = models.IntegerField(default=0)
    history = JobHistoricalRecords()

    def __str__(self):
        return self.name

    def get_history(self, version):
        return self.history.filter(version=version).first()

    @property
    def last_execution(self):
        return self.executions.first()

    @property
    def date_last_run(self) -> datetime:
        return self.last_execution.date_created if self.last_execution else None

    @property
    def summary(self) -> dict:
        summary = {
            "total": self.executions.count(),
            "success": self.executions.filter(status=JobStatus.success).count(),
        }
        return summary

    @property
    def average_time_cost(self) -> int:
        return self.last_execution.time_cost if self.last_execution else 0

    def get_register_task(self):
        from ..tasks import run_ops_job
        name = "run_ops_job_period_{}".format(str(self.id)[:8])
        task = run_ops_job.name
        args = (str(self.id),)
        kwargs = {}
        return name, task, args, kwargs

    @property
    def inventory(self):
        host_callback = None
        if self.type == Types.upload_file:
            host_callback = partial(check_upload_permission, user=self.creator)
        return JMSPermedInventory(self.assets.all(), self.nodes.all(),
                                  self.runas_policy, self.runas, host_callback=host_callback,
                                  user=self.creator, module=self.module)

    @property
    def material(self) -> str:
        if self.type == 'script':
            info = json.loads(self.args or '{}')
            if info.get('library'):
                return "library:{}".format(info['library'])
            return "script:{}:v{}".format(self.script.name if self.script else info.get('name', ''), info.get('version', ''))
        if self.type == 'adhoc':
            return "{}:{}".format(self.module, self.args)
        if self.type == 'playbook':
            return "{}:{}:{}".format(self.org.name, self.creator.name, self.playbook.name)

    def create_execution(self):
        return self.executions.create(job_version=self.version, material=self.material, job_type=Types[self.type].value,
                                      creator=self.creator)

    class Meta:
        verbose_name = _("Job")
        unique_together = [('name', 'org_id', 'creator', 'type')]
        ordering = ['date_created']


zombie_task_exception = Exception(
    'This task has been marked as a zombie task because it has not updated its status for too long')


class JobExecution(JMSOrgBaseModel):
    id = models.UUIDField(default=uuid.uuid4, primary_key=True)
    task_id = models.UUIDField(null=True)
    status = models.CharField(max_length=16, verbose_name=_('Status'), default=JobStatus.running)
    job = models.ForeignKey(Job, on_delete=models.SET_NULL, related_name='executions', null=True)
    job_version = models.IntegerField(default=0)
    parameters = models.JSONField(default=dict, verbose_name=_('Parameters'))
    # XPAM: a script's secret parameters, encrypted, only until the run ends
    secret_parameters = EncryptTextField(default='', blank=True, verbose_name=_('Secret parameters'))
    result = models.JSONField(encoder=ModelJSONFieldEncoder, blank=True, null=True, verbose_name=_('Result'))
    summary = models.JSONField(encoder=ModelJSONFieldEncoder, default=dict, verbose_name=_('Summary'))
    creator = models.ForeignKey('users.User', verbose_name=_("Creator"), on_delete=models.SET_NULL, null=True)
    date_created = models.DateTimeField(auto_now_add=True, verbose_name=_('Date created'))
    date_start = models.DateTimeField(null=True, verbose_name=_('Date start'), db_index=True)
    date_finished = models.DateTimeField(null=True, verbose_name=_("Date finished"))

    material = models.TextField(default='', verbose_name=_('Material'), null=True, blank=True)
    job_type = models.CharField(max_length=128, choices=Types.choices, default=Types.adhoc,
                                verbose_name=_("Material Type"))

    # clean up zombie execution
    def get_status_display(self):
        return dict(JobStatus.choices).get(self.status, self.status)

    @classmethod
    def clean_unexpected_execution(cls):
        for execution in cls.objects.filter(status__in=[JobStatus.running]).all():
            if execution.date_created < (timezone.now() - timedelta(hours=3)):
                execution.set_error(zombie_task_exception)

    @property
    def current_job(self):
        if self.job.version != self.job_version:
            return self.job.get_history(self.job_version)
        return self.job

    @cached_property
    def inventory(self):
        return self.current_job.inventory

    def compile_shell(self):
        if self.current_job.type != 'adhoc':
            return

        module = self.current_job.module

        db_modules = ('mysql', 'postgresql', 'sqlserver', 'oracle')
        db_module_name_map = {
            'mysql': 'community.mysql.mysql_query',
            'postgresql': 'community.postgresql.postgresql_query',
            'sqlserver': 'mssql_script',
        }
        extra_query_token_map = {
            'sqlserver': 'script'
        }
        extra_login_db_token_map = {
            'sqlserver': 'name'
        }

        if module in db_modules:
            login_db_token = extra_login_db_token_map.get(module, 'login_db')
            query_token = extra_query_token_map.get(module, 'query')
            module = db_module_name_map.get(module, None)
            if not module:
                print('not support db module: {}'.format(module))
                raise Exception('not support db module: {}'.format(module))

            # XPAM: database jobs run with the server's full Ansible rights (the module runs on this server and needs
            # the account's secret), so the user's query must reach the module as plain text: as one JSON value (a
            # quote in it started further module options -- another login_host received the account's password) and
            # with template syntax escaped (it ran on this server). Job variables are filled in as text first.
            login_args = {
                'login_host': '{{login_host}}',
                'login_user': '{{login_user}}',
                'login_password': '{{login_password}}',
                'login_port': '{{login_port}}',
                login_db_token: '{{login_db}}',
            }
            if module == 'mssql_script':
                login_args['encryption'] = '{{jms_asset.encryption | default(None) }}'
                login_args['tds_version'] = '{{jms_asset.tds_version | default(None) }}'
            login_args[query_token] = self.literal_args()
            return module, json.dumps(login_args)

        if module == 'win_shell':
            module = 'ansible.windows.win_shell'

        if self.current_job.module in ['python']:
            module = "shell"

        shell = self.current_job.args
        if self.current_job.chdir:
            if module == "shell":
                shell += " chdir={}".format(self.current_job.chdir)
        if self.current_job.module in ['python']:
            shell += " executable={}".format(self.current_job.module)

        if module == JobModules.huawei.value:
            module = 'ce_command'
            # (runs with the server's full Ansible rights too: the user's text as one plain value)
            shell = json.dumps({'commands': self.literal_args()})

        return module, shell

    def literal_args(self):
        """
        The job's text for a module that runs with the server's full Ansible rights: job variables
        ({{ jms_name }}) replaced by their values as text, everything else kept literal.
        """
        if isinstance(self.parameters, str):
            variables = json.loads(self.parameters)
        else:
            variables = dict(self.parameters or {})
        variables.update(self.gather_static_variables())

        def fill(match):
            name = match.group(1)
            return str(variables[name]) if name in variables else match.group(0)

        text = re.sub(r'\{\{\s*(jms_\w+)\s*\}\}', fill, self.current_job.args or '')
        return escape_jinja2_syntax(text)

    def get_runner(self):
        inv = self.inventory
        inv.write_to_file(self.inventory_path)
        self.summary = self.result = {"excludes": {}}
        if len(inv.exclude_hosts) > 0:
            self.summary.update({"excludes": inv.exclude_hosts})
            self.result.update({"excludes": inv.exclude_hosts})
            self.save()

        if isinstance(self.parameters, str):
            extra_vars = json.loads(self.parameters)
        else:
            extra_vars = self.parameters if self.parameters else {}
        static_variables = self.gather_static_variables()
        extra_vars.update(static_variables)

        if self.current_job.type == Types.adhoc:
            module, args = self.compile_shell()

            runner = AdHocRunner(
                self.inventory_path,
                self.job.module,
                module,
                timeout=self.current_job.timeout,
                module_args=args,
                pattern="all",
                project_dir=self.private_dir,
                extra_vars=extra_vars,
                remote=runner_enabled(),
            )
        elif self.current_job.type == Types.playbook:
            runner = PlaybookRunner(
                self.inventory_path,
                self.current_job.playbook.entry,
                self.private_dir,
                extra_vars=extra_vars,
                user_job=True,
                remote=runner_enabled(),
            )
        elif self.current_job.type == Types.script and self.script_info.get('kind') == 'device':
            runner = AdHocRunner(
                self.inventory_path,
                'network_commands',
                'network_commands',
                timeout=self.current_job.timeout,
                module_args=self.device_module_args(),
                pattern="all",
                project_dir=self.private_dir,
                extra_vars=extra_vars,
                remote=runner_enabled(),
            )
        elif self.current_job.type == Types.script:
            runner = PlaybookRunner(
                self.inventory_path,
                self.write_script_project(),
                self.private_dir,
                extra_vars=self.script_extra_vars(extra_vars),
                user_job=True,
                generated=True,
                remote=runner_enabled(),
            )
        elif self.current_job.type == Types.upload_file:
            job_id = self.current_job.id
            args = json.loads(self.current_job.args)
            dst_path = args.get('dst_path', '/')
            runner = UploadFileRunner(self.inventory_path, self.private_dir, job_id, dst_path,
                                      remote=runner_enabled())
        else:
            raise Exception("unsupported job type")
        return runner

    # ---------------------------------------------------------------- XPAM Automation: scripts
    @cached_property
    def script_info(self):
        return json.loads(self.current_job.args or '{}') if self.current_job.type == Types.script else {}

    @cached_property
    def script_secrets(self):
        if not self.secret_parameters:
            return {}
        try:
            return json.loads(self.secret_parameters)
        except ValueError:
            return {}

    def write_script_project(self):
        """The playbook XPAM writes for a script run: copy the script to the server, run it with its interpreter
        and the parameters as environment variables, remove it (the script module does). Returns its entry."""
        info = self.script_info
        project = os.path.join(self.private_dir, 'project')
        os.makedirs(os.path.join(project, 'files'), mode=0o700, exist_ok=True)
        name = 'xpam_script.' + info['extension']
        with open(os.path.join(project, 'files', name), 'w', newline='\n') as f:
            f.write(info['content'])
        # the parameter values as the script's environment, each marked `!unsafe`: Ansible never treats them as
        # a template (a value is data, whatever it contains); JSON strings are valid YAML double-quoted scalars
        env = {}
        env.update({k: str(v) for k, v in (info.get('values') or {}).items()})
        env.update({k: str(v) for k, v in self.script_secrets.items()})
        lines = [
            '- hosts: all',
            '  gather_facts: false',
            '  tasks:',
            '    - name: script',
            '      ansible.builtin.script:',
            '        cmd: %s' % json.dumps(name),
        ]
        if info.get('executable'):
            lines.append('        executable: %s' % json.dumps(info['executable']))
        lines.append('      timeout: %d' % max(10, int(info.get('timeout') or 600)))
        if env:
            lines.append('      environment:')
            for key, value in sorted(env.items()):
                if not PARAM_NAME.match(key):
                    raise Exception('Invalid parameter name: %s' % key)
                lines.append('        %s: !unsafe %s' % (key, json.dumps(value)))
        entry = os.path.join(project, 'main.yml')
        with open(entry, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        os.chmod(entry, 0o600)
        return entry

    def device_module_args(self):
        """A device item's module arguments: the sign-in from XPAM's inventory, its commands kept literal."""
        commands = escape_jinja2_syntax(self.script_info.get('commands') or {})
        return json.dumps({
            'login_host': '{{ login_host }}', 'login_port': '{{ login_port }}', 'login_user': '{{ login_user }}',
            'login_password': '{{ login_password }}', 'login_secret_type': '{{ login_secret_type }}',
            'login_private_key_path': '{{ login_private_key_path }}', 'platform': '{{ device_platform }}',
            'commands': commands, 'timeout': 30,
        })

    def script_extra_vars(self, extra_vars):
        return dict(extra_vars)

    def check_script(self):
        """The owner's rules for scripts that are not approved, and the command filter rules on its lines."""
        from ops.models.script import Script
        from ops.library import get_item
        if self.script_info.get('library'):
            # (an item of XPAM's library: XPAM wrote it, it needs no approval)
            if not get_item(self.script_info['library']):
                raise Exception('This automation is no longer in the library')
        else:
            script = Script.objects.filter(id=self.current_job.script_id).first() if self.current_job.script_id else None
            if not script:
                raise Exception('The script no longer exists')
            if script.version != self.script_info.get('version'):
                raise Exception('The script changed after this run was started; start it again')
            refusal = script.run_refusal(self.creator, list(self.inventory.assets))
            if refusal:
                raise Exception(str(refusal))
        for asset in self.inventory.assets:
            acls = CommandFilterACL.filter_queryset(user=self.creator, asset=asset, is_active=True,
                                                    account_username=self.current_job.runas)
            for acl in acls:
                for cg in acl.command_groups.all():
                    lines = (self.script_info.get('content') or '').splitlines()
                    for vendor_commands in (self.script_info.get('commands') or {}).values():
                        lines += list(vendor_commands)
                    for line in lines:
                        if not line.strip() or line.strip().startswith('#'):
                            continue
                        matched, __ = cg.match(line)
                        if matched and not acl.is_action(CommandFilterACL.ActionChoices.accept) \
                                and not acl.is_action(CommandFilterACL.ActionChoices.warning):
                            raise Exception('The script is refused by the command filter rule %s: %s' % (acl, line[:200]))

    def gather_static_variables(self):
        default = {
            JMS_JOB_ID: str(self.current_job.id),
            JMS_JOB_NAME: self.current_job.name,
        }
        if self.creator:
            default.update({JMS_USERNAME: self.creator.username})
        return default

    @property
    def short_id(self):
        return str(self.id).split('-')[-1]

    @property
    def time_cost(self) -> int:
        if not self.date_start:
            return 0
        if self.is_finished:
            return (self.date_finished - self.date_start).total_seconds()
        return (timezone.now() - self.date_start).total_seconds()

    @property
    def timedelta(self) -> timedelta:
        if self.date_start and self.date_finished:
            return self.date_finished - self.date_start
        return None

    @property
    def is_finished(self) -> bool:
        return self.status in [JobStatus.success, JobStatus.failed, JobStatus.timeout]

    @property
    def is_success(self) -> bool:
        return self.status == JobStatus.success

    @property
    def inventory_path(self) -> str:
        return os.path.join(self.private_dir, 'inventory', 'hosts')

    @property
    def private_dir(self) -> str:
        uniq = self.date_created.strftime('%Y%m%d_%H%M%S') + '_' + self.short_id
        job_name = self.current_job.name if self.current_job.name else 'instant'
        # XPAM: the name is the user's text; as a folder name it must stay inside the jobs folder ("../..")
        job_name = re.sub(r'[^\w.-]', '_', job_name).lstrip('.') or 'job'
        return os.path.join(settings.ANSIBLE_DIR, job_name, uniq)

    def set_error(self, error):
        this = self.__class__.objects.get(id=self.id)  # 重新获取一次，避免数据库超时连接超时
        this.status = JobStatus.failed
        this.summary.update({'error': str(error)})
        this.finish_task()
        stopped = 'user cancel' in str(error) or 'revoke task' in str(error)
        finish_hosts(this, HostResult.stopped if stopped else HostResult.failed, reason=str(error)[:500])
        this.notify_finished()

    def set_result(self, cb):
        status_mapper = {
            'successful': JobStatus.success,
        }
        this = self.__class__.objects.get(id=self.id)
        this.status = status_mapper.get(cb.status, cb.status)
        this.summary.update(cb.summary)
        if this.result:
            this.result.update(cb.result)
        else:
            this.result = cb.result
        this.result = json.loads(json.dumps(this.result).replace('\\u0000', ''))
        if self.script_secrets:
            this.result = json.loads(mask(json.dumps(this.result), [json.dumps(v)[1:-1] for v in self.script_secrets.values()]))
        this.finish_task()
        final = {JobStatus.timeout: HostResult.timeout, 'canceled': HostResult.stopped}.get(this.status, HostResult.worked)
        finish_hosts(this, final, success_text=self.script_info.get('success_text') or '')
        this.notify_finished()

    def finish_task(self):
        self.date_finished = timezone.now()
        self.secret_parameters = ''   # (a script's secrets are kept only while it runs)
        self.save(update_fields=['result', 'status', 'summary', 'date_finished', 'secret_parameters'])

    def notify_finished(self):
        """XPAM: the author of a script run hears how it ended (per their notification settings)."""
        if not (self.job and self.job.type == Types.script and self.creator):
            return
        try:
            from ops.notifications import JobFinishedMsg
            JobFinishedMsg(self.creator, self).publish_async()
        except Exception as e:
            logging.error('job notification: %s', e)

    def set_celery_id(self):
        if not current_task:
            return
        task_id = current_task.request.root_id
        self.task_id = task_id

    def match_command_group(self, acl, asset):
        for cg in acl.command_groups.all():
            matched, __ = cg.match(self.current_job.args)
            if matched:
                if acl.is_action(CommandFilterACL.ActionChoices.accept):
                    return True
                elif acl.is_action(CommandFilterACL.ActionChoices.reject) or acl.is_action(
                        CommandFilterACL.ActionChoices.review):
                    print("\033[31mcommand \'{}\' on asset {}({}) is rejected by acl {}\033[0m"
                          .format(self.current_job.args, asset.name, asset.address, acl))
                    CommandExecutionAlert({
                        "assets": self.inventory.assets,
                        "input": self.material,
                        "risk_level": RiskLevelChoices.reject,
                        "user": self.creator,
                    }).publish_async()
                    raise Exception("command is rejected by ACL")
                elif acl.is_action(CommandFilterACL.ActionChoices.warning):
                    command = {
                        'input': self.material,
                        'user': self.creator.name,
                        'asset': asset.name,
                        'cmd_filter_acl': str(acl.id),
                        'cmd_group': str(cg.id),
                        'risk_level': RiskLevelChoices.warning,
                        'org_id': self.org_id,
                        '_account': self.current_job.runas,
                        '_cmd_filter_acl': acl,
                        '_cmd_group': cg,
                        '_org_name': self.org_name,
                    }
                    for reviewer in acl.reviewers.all():
                        CommandWarningMessage(reviewer, command).publish_async()
                    return True
        return False

    def check_command_acl(self):
        for asset in self.inventory.assets:
            acls = CommandFilterACL.filter_queryset(
                user=self.creator,
                asset=asset,
                is_active=True,
                account_username=self.current_job.runas)
            for acl in acls:
                if self.match_command_group(acl, asset):
                    break
        command = self.current_job.args
        if command and set(command.split()).intersection(set(settings.SECURITY_COMMAND_BLACKLIST)):
            CommandExecutionAlert({
                "assets": self.inventory.assets,
                "input": self.material,
                "risk_level": RiskLevelChoices.reject,
                "user": self.creator,
            }).publish_async()
            raise CommandInBlackListException(
                "Command is rejected by black list: {}".format(self.current_job.args))

    def check_danger_keywords(self):
        lines = self.job.playbook.check_dangerous_keywords()
        if len(lines) > 0:
            for line in lines:
                print('\033[31mThe {} line of the file \'{}\' contains the '
                      'dangerous keyword \'{}\'\033[0m'.format(line['line'], line['file'], line['keyword']))
            raise Exception("Playbook contains dangerous keywords")

    def check_assets_perms(self):
        assets = self.inventory.assets
        all_permed_assets = UserPermAssetUtil(self.creator).get_all_assets()
        has_permed_assets = set(assets) & set(all_permed_assets)

        error_assets_count = 0
        for asset in assets:
            if asset not in has_permed_assets:
                print("\033[31mAsset {}({}) has no access permission\033[0m".format(asset.name, asset.address))
                error_assets_count += 1

        if error_assets_count > 0:
            raise Exception("You do not have access rights to {} assets".format(error_assets_count))

    def check_data_masking_rules_acls(self):
        for asset in self.inventory.assets:
            acls = DataMaskingRule.filter_queryset(
                user=self.creator,
                asset=asset,
                is_active=True,
                account_username=self.current_job.runas
            )
            protocols = [p.name for p in asset.protocols.all()]
            if acls and set(protocols) & {'mariadb', 'mysql', 'postgresql', 'sqlserver'}:
                print(
                    "\033[31mcommand \'{}\' on asset {}({}) and account {} is rejected by data masking rules acl {}\033[0m"
                    .format(self.current_job.args, asset.name, asset.address, self.current_job.runas, list(acls))
                )
                raise Exception("Command is rejected by data masking rules ACL")

    def check_assets_acls(self):
        if self.current_job.type == 'script':
            self.check_script()
        self.check_data_masking_rules_acls()
        if self.current_job.type == 'playbook':
            self.check_danger_keywords()
        if self.current_job.type == 'adhoc':
            self.check_command_acl()

    def before_start(self):
        self.check_assets_perms()
        self.check_assets_acls()

    def start(self, **kwargs):
        self.date_start = timezone.now()
        self.set_celery_id()
        self.save()
        self.before_start()

        runner = self.get_runner()
        prepare_hosts(self, self.inventory)
        runner.cb = HostResultCallback(self.task_id, execution=self, secrets=list(self.script_secrets.values()))
        ssh_tunnel = SSHTunnelManager()
        ssh_tunnel.local_gateway_prepare(runner)
        try:
            cb = runner.run(**kwargs)
            self.set_result(cb)
            return cb
        except CommandInBlackListException as e:
            print(e)
            self.set_error(e)
        except Exception as e:
            logging.error(e, exc_info=True)
            self.set_error(e)
        finally:
            close_callback = getattr(runner.cb, 'close', None)
            if close_callback:
                close_callback()
            ssh_tunnel.local_gateway_clean(runner)

    def stop(self):
        from ops.signal_handlers import job_execution_stop_pub_sub
        # XPAM: a job on the runner service stops when its stop file appears (the worker watches for it)
        try:
            if os.path.isdir(self.private_dir):
                open(os.path.join(self.private_dir, STOP_FILE), 'w').close()
        except OSError as e:
            print(e)
        pid_path = os.path.join(self.private_dir, "local.pid")
        if os.path.exists(pid_path):
            with open(pid_path) as f:
                try:
                    pid = f.read()
                    job_execution_stop_pub_sub.publish(int(pid))
                except Exception as e:
                    print(e)
        self.set_error('Job stop by "user cancel"')

    class Meta:
        verbose_name = _("Job Execution")
        ordering = ['-date_created']
