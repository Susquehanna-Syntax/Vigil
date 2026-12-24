"""Wake-before-window (2027.1 wol.1b): a policy that opts in wakes its offline
hosts shortly before its window opens, and beat schedules that as a second task
ten minutes ahead of the window the policy already runs on.

The picker and the endpoint live in ``apps.hosts``; what is under test here is
the policy half — the opt-in flag, the beat task that walks the policy's offline
hosts, and keeping the pre-window crontab in step with the policy."""
import uuid

from django.test import TestCase
from django_celery_beat.models import PeriodicTask

from apps.hosts.models import Host, HostInventory
from apps.tasks.models import Task

from .models import UpdatePolicy
from .tasks import run_pre_window_wake, sync_periodic_task, wake_task_name


def iface(name="eth0", mac="aa:bb:cc:dd:ee:ff", ipv4="10.0.0.5", prefix=24, broadcast=None):
    return {"name": name, "mac": mac, "ipv4": ipv4, "prefix": prefix, "broadcast": broadcast}


def host(name, *, status, wol=False, interfaces=None, mode=Host.Mode.MANAGED):
    h = Host.objects.create(hostname=name, mode=mode, status=status,
                            agent_token=uuid.uuid4().hex)
    if wol:
        h.agent_features = ["wol_sender"]
        h.save(update_fields=["agent_features"])
    if interfaces is not None:
        HostInventory.objects.create(host=h, interfaces=interfaces)
    return h


class WakeBeforeWindowModelTests(TestCase):
    def test_a_policy_does_not_wake_by_default(self):
        policy = UpdatePolicy.objects.create(name="p")
        self.assertFalse(policy.wake_before_window)


class PreWindowWakeTests(TestCase):
    def _policy(self, *, wake=True, **fields):
        return UpdatePolicy.objects.create(name="desktops", wake_before_window=wake, **fields)

    def test_offline_targets_are_woken_and_online_ones_left_alone(self):
        policy = self._policy()
        target = host("sleepy", status=Host.Status.OFFLINE,
                      interfaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9", prefix=24)])
        peer = host("awake", status=Host.Status.ONLINE, wol=True,
                    interfaces=[iface(ipv4="10.0.0.10", prefix=24)])

        run_pre_window_wake(str(policy.id))

        task = Task.objects.get(action="wake_on_lan")
        self.assertEqual(task.host_id, peer.id)
        self.assertEqual(task.state, Task.State.PENDING)
        self.assertEqual(task.params, {"mac": "11:22:33:44:55:66",
                                       "broadcast": "10.0.0.255", "port": 9})
        self.assertNotEqual(task.host_id, target.id)

    def test_it_fires_once_per_window(self):
        policy = self._policy()
        host("sleepy", status=Host.Status.OFFLINE,
             interfaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9", prefix=24)])
        host("awake", status=Host.Status.ONLINE, wol=True,
             interfaces=[iface(ipv4="10.0.0.10", prefix=24)])

        run_pre_window_wake(str(policy.id))
        run_pre_window_wake(str(policy.id))

        self.assertEqual(Task.objects.filter(action="wake_on_lan").count(), 1)

    def test_a_policy_that_did_not_opt_in_does_not_wake(self):
        policy = self._policy(wake=False)
        host("sleepy", status=Host.Status.OFFLINE,
             interfaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9", prefix=24)])
        host("awake", status=Host.Status.ONLINE, wol=True,
             interfaces=[iface(ipv4="10.0.0.10", prefix=24)])

        self.assertEqual(run_pre_window_wake(str(policy.id)), "skipped")
        self.assertFalse(Task.objects.exists())


class PreWindowScheduleTests(TestCase):
    def test_waking_adds_a_beat_task_ten_minutes_before_the_window(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="2",
                                             wake_before_window=True)
        sync_periodic_task(policy)

        window = PeriodicTask.objects.get(name=f"policy:{policy.id}")
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        self.assertEqual((window.crontab.minute, window.crontab.hour), ("5", "2"))
        self.assertEqual((wake.crontab.minute, wake.crontab.hour), ("55", "1"))
        self.assertEqual(wake.task, "apps.policies.tasks.run_pre_window_wake")

    def test_the_pre_window_wake_wraps_over_midnight(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="0",
                                             wake_before_window=True)
        sync_periodic_task(policy)
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        self.assertEqual((wake.crontab.minute, wake.crontab.hour), ("55", "23"))

    def test_a_wrapped_wake_moves_its_weekdays_back_a_day(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="0",
                                             cron_dow="1,3", wake_before_window=True)
        sync_periodic_task(policy)
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        # Monday and Wednesday 00:05 windows wake Sunday and Tuesday at 23:55.
        self.assertEqual((wake.crontab.minute, wake.crontab.hour, wake.crontab.day_of_week),
                         ("55", "23", "0,2"))
        policy.cron_dow = "0"
        sync_periodic_task(policy)
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        self.assertEqual(wake.crontab.day_of_week, "6")

    def test_a_wrapped_weekday_range_shifts_too(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="0",
                                             cron_dow="1-5", wake_before_window=True)
        sync_periodic_task(policy)
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        # Monday to Friday 00:05 windows wake Sunday to Thursday at 23:55.
        self.assertEqual(wake.crontab.day_of_week, "0,1,2,3,4")

    def test_an_unwrapped_wake_keeps_the_policy_weekdays(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="2",
                                             cron_dow="1,3", wake_before_window=True)
        sync_periodic_task(policy)
        wake = PeriodicTask.objects.get(name=wake_task_name(policy))
        self.assertEqual(wake.crontab.day_of_week, "1,3")

    def test_no_opt_in_means_no_pre_window_beat_task(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="2")
        sync_periodic_task(policy)
        self.assertFalse(PeriodicTask.objects.filter(name=wake_task_name(policy)).exists())

    def test_an_ambiguous_window_gets_no_pre_window_beat_task(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="*/15", cron_hour="2",
                                             wake_before_window=True)
        sync_periodic_task(policy)
        self.assertFalse(PeriodicTask.objects.filter(name=wake_task_name(policy)).exists())

    def test_toggling_wake_off_removes_the_beat_task(self):
        policy = UpdatePolicy.objects.create(name="p", cron_minute="5", cron_hour="2",
                                             wake_before_window=True)
        sync_periodic_task(policy)
        self.assertTrue(PeriodicTask.objects.filter(name=wake_task_name(policy)).exists())

        policy.wake_before_window = False
        policy.save()
        sync_periodic_task(policy)
        self.assertFalse(PeriodicTask.objects.filter(name=wake_task_name(policy)).exists())
