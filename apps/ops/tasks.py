# coding: utf-8
import datetime
import os

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_celery_beat.models import PeriodicTask

from common.const.crontab import CRONTAB_AT_AM_TWO
from common.utils import get_logger, get_object_or_none, get_log_keep_day
from ops.celery import app
from ops.const import Types
from ops.serializers.job import JobExecutionSerializer
from orgs.utils import tmp_to_org, tmp_to_root_org
from .celery.decorator import (
    register_as_period_task, after_app_ready_start
)
from .celery.utils import (
    create_or_update_celery_periodic_tasks, get_celery_periodic_task,
    disable_celery_periodic_task, delete_celery_periodic_task
)
from .models import Job, JobExecution
from .const import automation_licensed
from .notifications import ServerPerformanceCheckUtil

logger = get_logger(__file__)


def job_task_activity_callback(self, job_id, *args, **kwargs):
    job = get_object_or_none(Job, id=job_id)
    if not job:
        return
    resource_ids = [job.id]
    org_id = job.org_id
    return resource_ids, org_id


def _run_ops_job_execution(execution):
    try:
        with tmp_to_org(execution.org):
            execution.start()
    except SoftTimeLimitExceeded:
        execution.set_error('Run timeout')
        logger.error("Run adhoc timeout")
    except Exception as e:
        execution.set_error(e)
        logger.error("Start adhoc execution error: {}".format(e))


@shared_task(
    soft_time_limit=60,
    queue="ansible",
    verbose_name=_("Run ansible task"),
    activity_callback=job_task_activity_callback,
    description=_(
        "Execute scheduled adhoc and playbooks, periodically invoking the task for execution"
    )
)
def run_ops_job(job_id):
    with tmp_to_root_org():
        job = get_object_or_none(Job, id=job_id)
    if not job:
        logger.error("Did not get the execution: {}".format(job_id))
        return
    if job.type != Types.upload_file and (not settings.SECURITY_COMMAND_EXECUTION or not automation_licensed()):
        return
    with tmp_to_org(job.org):
        execution = job.create_execution()
        execution.creator = job.creator
        if job.periodic_variable:
            execution.parameters = JobExecutionSerializer().validate_parameters(job.periodic_variable)
        execution.save()
        # XPAM: the run itself in its own task, with a time limit that follows the job (this task's 60 s would end
        # every scheduled run that takes longer)
        dispatch_execution(execution, job.assets.count() + job.nodes.count(), job.timeout)


def dispatch_execution(execution, server_count, timeout):
    import math
    rounds = max(1, math.ceil(max(1, server_count) / 20))
    soft = max(60, int(timeout or 0)) * rounds + 180
    run_ops_job_execution.apply_async((str(execution.id),), task_id=str(execution.id),
                                      soft_time_limit=soft, time_limit=soft + 60)


@shared_task(
    soft_time_limit=120,
    queue="ansible",
    verbose_name=_("Run automation trigger"),
    description=_("XPAM Automation: runs a script or library item on a server that was just added")
)
def run_automation_trigger(trigger_id, asset_id):
    """A trigger fired for a new server: the run, as the trigger's creator, on that server only."""
    import json
    import uuid
    from assets.models import Asset
    from .models import AutomationTrigger
    with tmp_to_root_org():
        trigger = AutomationTrigger.objects.filter(id=trigger_id, is_active=True).first()
        asset = Asset.objects.filter(id=asset_id).first()
    if not trigger or not asset or not trigger.creator:
        return
    if not settings.SECURITY_COMMAND_EXECUTION or not automation_licensed():
        return
    from .api.script import script_info, library_info, job_module_of, LibraryParams
    from .serializers.script import check_values
    from .library import get_item
    with tmp_to_org(trigger.org):
        if not trigger.matches(asset):
            return
        try:
            if trigger.script_id:
                script = trigger.script
                if not script.is_approved:
                    logger.warning('Trigger %s: the script %s is not approved; not run', trigger, script)
                    return
                plain, secret = check_values(script, trigger.parameters, require_secrets=False)
                info = script_info(script, plain, {})
            else:
                item = get_item(trigger.library)
                if not item:
                    logger.warning('Trigger %s: library item %s not found', trigger, trigger.library)
                    return
                plain, secret = check_values(LibraryParams(item), trigger.parameters, require_secrets=False)
                info = library_info(item, plain, {})
        except Exception as e:
            logger.warning('Trigger %s: %s', trigger, e)
            return
        job = Job.objects.create(
            name='trigger-%s' % uuid.uuid4().hex[:12], instant=True, type=Types.script,
            script=trigger.script, module=job_module_of(info), args=json.dumps(info), runas=trigger.runas,
            runas_policy=trigger.runas_policy, timeout=info.get('timeout') or 600, creator=trigger.creator,
            org_id=trigger.org_id,
        )
        job.assets.set([asset])
        execution = job.create_execution()
        execution.creator = trigger.creator
        execution.parameters = {'values': plain, 'trigger': str(trigger.id)}
        execution.save()
        AutomationTrigger.objects.filter(id=trigger.id).update(date_last_run=timezone.now(), last_execution=execution)
        dispatch_execution(execution, 1, job.timeout)


def job_execution_task_activity_callback(self, execution_id, *args, **kwargs):
    execution = get_object_or_none(JobExecution, id=execution_id)
    if not execution:
        return
    resource_ids = [execution.id]
    org_id = execution.org_id
    return resource_ids, org_id


@shared_task(
    soft_time_limit=60,
    queue="ansible",
    verbose_name=_("Run ansible task execution"),
    activity_callback=job_execution_task_activity_callback,
    description=_(
        "Execute the task when manually adhoc or playbooks"
    )
)
def run_ops_job_execution(execution_id, **kwargs):
    with tmp_to_root_org():
        execution = get_object_or_none(JobExecution, id=execution_id)
    if not execution:
        logger.error("Did not get the execution: {}".format(execution_id))
        return
    if execution.job.type != Types.upload_file and (
            not settings.SECURITY_COMMAND_EXECUTION or not automation_licensed()):
        execution.set_error('Automation is switched off or not part of this licence')
        return
    _run_ops_job_execution(execution)


@shared_task(
    verbose_name=_('Clear periodic tasks'),
    description=_(
        "At system startup, clean up celery tasks that no longer exist"
    )
)
@after_app_ready_start
def clean_celery_periodic_tasks():
    """清除celery定时任务"""
    logger.info('Start clean celery periodic tasks.')
    register_tasks = PeriodicTask.objects.all()
    for task in register_tasks:
        if task.task in app.tasks:
            continue

        task_name = task.name
        logger.info('Start clean task: {}'.format(task_name))
        disable_celery_periodic_task(task_name)
        delete_celery_periodic_task(task_name)
        task = get_celery_periodic_task(task_name)
        if task is None:
            logger.info('Clean task success: {}'.format(task_name))
        else:
            logger.info('Clean task failure: {}'.format(task))


@shared_task(
    verbose_name=_('Create or update periodic tasks'),
    description=_(
        """With version iterations, new tasks may be added, or task names and execution times may 
        be modified. Therefore, upon system startup, tasks will be registered or the parameters 
        of scheduled tasks will be updated"""
    )
)
@after_app_ready_start
def create_or_update_registered_periodic_tasks():
    from .celery.decorator import get_register_period_tasks
    for task in get_register_period_tasks():
        create_or_update_celery_periodic_tasks(task)


@shared_task(
    verbose_name=_("Periodic check service performance"),
    description=_(
        """Check every hour whether each component is offline and whether the CPU, memory, 
        and disk usage exceed the thresholds, and send an alert message to the administrator"""
    )
)
@register_as_period_task(interval=300)
def check_server_performance_period():
    if os.environ.get('SKIP_SERVER_PERFORMANCE_CHECK', False):
        return
    ServerPerformanceCheckUtil().check_and_publish()


@shared_task(
    verbose_name=_("Clean up unexpected jobs"),
    description=_(
        """Due to exceptions caused by executing adhoc and playbooks in the Job Center, 
        which result in the task status not being updated, the system will clean up abnormal jobs 
        that have not been completed for more than 3 hours every hour and mark these tasks as 
        failed"""
    )
)
@register_as_period_task(interval=3600)
def clean_up_unexpected_jobs():
    with tmp_to_root_org():
        JobExecution.clean_unexpected_execution()


@shared_task(
    verbose_name=_('Clean job_execution db record'),
    description=_(
        """Due to the execution of adhoc and playbooks in the Job Center, execution records will 
        be generated. The system will clean up records that exceed the retention period every day 
        at 2 a.m., based on the configuration of 'System Settings - Tasks - Regular clean-up - 
        Job execution retention days'"""
    )
)
@register_as_period_task(crontab=CRONTAB_AT_AM_TWO)
def clean_job_execution_period():
    logger.info("Start clean job_execution db record")
    now = timezone.now()
    days = get_log_keep_day('JOB_EXECUTION_KEEP_DAYS')
    expired_day = now - datetime.timedelta(days=days)
    with tmp_to_root_org():
        del_res = JobExecution.objects.filter(date_created__lt=expired_day).delete()
        logger.info(
            f"clean job_execution db record success! delete {days} days {del_res[0]} records")

# 测试使用，注释隐藏
# @shared_task
# def longtime_add(x, y):
#     print('long time task begins')
#     time.sleep(50)
#     print('long time task finished')
#     return x + y
