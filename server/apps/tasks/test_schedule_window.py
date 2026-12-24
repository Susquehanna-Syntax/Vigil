"""Tests for schedule window day matching and end-boundary inclusivity."""

from django.test import SimpleTestCase

from apps.policies.compile import window_schedule
from apps.policies.models import UpdatePolicy
from apps.tasks.spec._flow import schedule_window_active

MON, TUE, FRI, SAT = 0, 1, 4, 5

FRIDAY_NIGHT = {"window": {
    "start_hour": 23, "start_minute": 0, "end_hour": 2, "end_minute": 0,
    "days": [FRI]}}
DAYTIME_HALF_PAST = {"window": {
    "start_hour": 8, "start_minute": 0, "end_hour": 17, "end_minute": 30}}
DAYTIME_WHOLE_HOUR = {"window": {
    "start_hour": 8, "start_minute": 0, "end_hour": 17, "end_minute": 0}}
OVERNIGHT_ALL_DAYS = {"window": {
    "start_hour": 22, "start_minute": 0, "end_hour": 6, "end_minute": 0}}


class ScheduleWindowActiveTests(SimpleTestCase):
    def test_after_midnight_belongs_to_the_day_that_opened_it(self):
        active = schedule_window_active(FRIDAY_NIGHT, weekday=FRI, hour=23, minute=30)
        self.assertTrue(active)
        self.assertTrue(schedule_window_active(FRIDAY_NIGHT, weekday=SAT, hour=1))
        # "through :59": the end hour's last minute is still inside.
        self.assertTrue(schedule_window_active(FRIDAY_NIGHT, weekday=SAT, hour=2, minute=59))
        self.assertFalse(schedule_window_active(FRIDAY_NIGHT, weekday=SAT, hour=3))
        # Friday 01:00 is Thursday night's window, and Thursday isn't in days.
        self.assertFalse(schedule_window_active(FRIDAY_NIGHT, weekday=FRI, hour=1))
        self.assertFalse(schedule_window_active(FRIDAY_NIGHT, weekday=SAT, hour=23, minute=30))

    def test_non_zero_end_minute_ends_exactly_then(self):
        self.assertTrue(schedule_window_active(DAYTIME_HALF_PAST, weekday=TUE, hour=17, minute=30))
        self.assertFalse(schedule_window_active(DAYTIME_HALF_PAST, weekday=TUE, hour=17, minute=31))
        self.assertFalse(schedule_window_active(DAYTIME_HALF_PAST, weekday=TUE, hour=18, minute=29))

    def test_zero_end_minute_runs_through_the_hour(self):
        self.assertTrue(schedule_window_active(DAYTIME_WHOLE_HOUR, weekday=TUE, hour=17, minute=59))
        self.assertFalse(schedule_window_active(DAYTIME_WHOLE_HOUR, weekday=TUE, hour=18))

    def test_all_days_wrapping_window_needs_no_previous_day(self):
        self.assertTrue(schedule_window_active(OVERNIGHT_ALL_DAYS, weekday=TUE, hour=23))
        self.assertTrue(schedule_window_active(OVERNIGHT_ALL_DAYS, weekday=TUE, hour=5))
        self.assertFalse(schedule_window_active(OVERNIGHT_ALL_DAYS, weekday=TUE, hour=12))

    def test_no_schedule_is_always_active(self):
        self.assertTrue(schedule_window_active(None, weekday=TUE, hour=3))
        self.assertTrue(schedule_window_active({}, weekday=TUE, hour=3))

    def test_policy_window_matches_the_day_it_opened(self):
        # cron dow 5 = Friday.
        schedule = window_schedule(UpdatePolicy(
            cron_minute="0", cron_hour="23", cron_dow="5", window_hours=4))
        self.assertTrue(schedule_window_active(schedule, weekday=SAT, hour=1))
        self.assertFalse(schedule_window_active(schedule, weekday=FRI, hour=1))
        self.assertTrue(schedule_window_active(schedule, weekday=SAT, hour=2, minute=59))
        self.assertFalse(schedule_window_active(schedule, weekday=SAT, hour=3))
