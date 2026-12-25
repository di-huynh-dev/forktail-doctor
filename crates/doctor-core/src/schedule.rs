use jiff::{Timestamp, ToSpan, civil, tz::TimeZone};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
#[non_exhaustive]
pub enum Repeat {
    Manual,
    Daily { at: civil::Time },
    Weekly { day: i8, at: civil::Time },
    EveryHours { hours: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub repeat: Repeat,
    pub time_zone: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub name: String,
    pub starts_at: Timestamp,
}

impl Schedule {
    pub fn manual() -> Self {
        Self {
            repeat: Repeat::Manual,
            time_zone: "UTC".into(),
            enabled: false,
        }
    }

    pub fn check(&self) -> Result<()> {
        self.zone()?;
        match self.repeat {
            Repeat::Weekly { day, .. } if !(1..=7).contains(&day) => {
                Err(Error::InvalidRecord("the weekday must be from 1 to 7"))
            }
            Repeat::EveryHours { hours } if !(1..=8760).contains(&hours) => Err(
                Error::InvalidRecord("the interval must be from 1 to 8760 hours"),
            ),
            _ => Ok(()),
        }
    }

    fn zone(&self) -> Result<TimeZone> {
        TimeZone::get(&self.time_zone).map_err(|_| {
            Error::InvalidRecord("unknown time zone. Use a name such as Asia/Ho_Chi_Minh")
        })
    }

    pub fn current_slot(&self, now: Timestamp) -> Result<Option<Slot>> {
        self.slot(now, 0)
    }

    pub fn next_slot(&self, now: Timestamp) -> Result<Option<Slot>> {
        self.slot(now, 1)
    }

    fn slot(&self, now: Timestamp, ahead: i64) -> Result<Option<Slot>> {
        let zone = self.zone()?;
        let today = zone.to_datetime(now).date();
        let (candidate, period) = match self.repeat {
            Repeat::Manual => return Ok(None),
            Repeat::EveryHours { hours } => {
                let length = i64::from(hours) * 3600;
                let index = now.as_second().div_euclid(length) + ahead;
                let starts_at = Timestamp::from_second(index * length).map_err(out_of_range)?;
                return Ok(Some(Slot {
                    name: format!("{hours}h-{index}"),
                    starts_at,
                }));
            }
            Repeat::Daily { at } => (today.to_datetime(at), 1),
            Repeat::Weekly { day, at } => {
                let back = (today.weekday().to_monday_one_offset() - day).rem_euclid(7);
                let date = today
                    .checked_sub(i64::from(back).days())
                    .map_err(out_of_range)?;
                (date.to_datetime(at), 7)
            }
        };
        let start = |local: civil::DateTime| {
            zone.to_ambiguous_timestamp(local)
                .compatible()
                .map_err(out_of_range)
        };
        let has_started = start(candidate)? <= now;
        let shift = (ahead - i64::from(!has_started)) * period;
        let local = candidate.checked_add(shift.days()).map_err(out_of_range)?;
        Ok(Some(Slot {
            name: local.to_string(),
            starts_at: start(local)?,
        }))
    }
}

fn out_of_range(_: jiff::Error) -> Error {
    Error::InvalidRecord("the schedule is outside the supported dates")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots(repeat: Repeat, zone: &str, now: &str) -> (String, String, String) {
        let schedule = Schedule {
            repeat,
            time_zone: zone.into(),
            enabled: true,
        };
        schedule.check().unwrap();
        let now = now.parse().unwrap();
        let current = schedule.current_slot(now).unwrap().unwrap();
        let next = schedule.next_slot(now).unwrap().unwrap();
        (
            current.name,
            current.starts_at.to_string(),
            next.starts_at.to_string(),
        )
    }

    #[test]
    fn follows_local_time() {
        let daily = Repeat::Daily {
            at: civil::time(9, 0, 0, 0),
        };
        let (name, start, next) = slots(daily, "Asia/Ho_Chi_Minh", "2026-03-10T01:00:00Z");
        assert_eq!(name, "2026-03-09T09:00:00");
        assert_eq!(
            (start.as_str(), next.as_str()),
            ("2026-03-09T02:00:00Z", "2026-03-10T02:00:00Z")
        );
        let weekly = Repeat::Weekly {
            day: 1,
            at: civil::time(9, 0, 0, 0),
        };
        let (name, _, next) = slots(weekly, "UTC", "2026-03-11T00:00:00Z");
        assert_eq!(
            (name.as_str(), next.as_str()),
            ("2026-03-09T09:00:00", "2026-03-16T09:00:00Z")
        );
        let (_, start, next) = slots(
            Repeat::EveryHours { hours: 6 },
            "UTC",
            "2026-03-11T07:00:00Z",
        );
        assert_eq!(
            (start.as_str(), next.as_str()),
            ("2026-03-11T06:00:00Z", "2026-03-11T12:00:00Z")
        );
    }

    #[test]
    fn a_repeated_hour_is_one_slot_and_a_skipped_hour_still_runs() {
        let daily = Repeat::Daily {
            at: civil::time(1, 30, 0, 0),
        };
        let first = slots(daily, "America/New_York", "2026-11-01T05:45:00Z");
        let second = slots(daily, "America/New_York", "2026-11-01T06:45:00Z");
        assert_eq!(first.0, second.0);
        let skipped = Repeat::Daily {
            at: civil::time(2, 30, 0, 0),
        };
        let (name, start, _) = slots(skipped, "America/New_York", "2026-03-08T12:00:00Z");
        assert_eq!(
            (name.as_str(), start.as_str()),
            ("2026-03-08T02:30:00", "2026-03-08T07:30:00Z")
        );
    }

    #[test]
    fn refuses_unknown_zones_and_impossible_intervals() {
        let mut schedule = Schedule::manual();
        assert!(!schedule.enabled);
        assert_eq!(schedule.current_slot(Timestamp::UNIX_EPOCH).unwrap(), None);
        schedule.time_zone = "Mars/Base".into();
        assert!(schedule.check().is_err());
        schedule.time_zone = "UTC".into();
        schedule.repeat = Repeat::EveryHours { hours: 0 };
        assert!(schedule.check().is_err());
    }
}
