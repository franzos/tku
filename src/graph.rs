use std::fmt::Display;
use std::io::stdout;

use anyhow::Result;
use chrono::{
    DateTime, Datelike, Duration, DurationRound, Local, NaiveTime, TimeZone, Timelike, Utc,
};
use ratatui::{
    backend::CrosstermBackend,
    crossterm::{cursor::MoveDown, execute},
    style::{Color, Style},
    widgets::{Bar, BarChart, BarGroup, Block},
    Terminal, TerminalOptions, Viewport,
};

use crate::cli::GraphPeriod;
use crate::types::UsageRecord;

const BAR_WIDTH: u16 = 3;
const BAR_GAP: u16 = 1;

/// The start of each bucket of `period`, oldest first. The last bucket holds `now`.
pub fn bucket_starts<Tz: TimeZone>(
    period: &GraphPeriod,
    relative: bool,
    now: DateTime<Utc>,
    tz: &Tz,
) -> Vec<DateTime<Utc>> {
    let (count, width) = match period {
        GraphPeriod::Day => (48, Duration::minutes(30)),
        GraphPeriod::Week => (28, Duration::hours(6)),
        GraphPeriod::Month => (30, Duration::days(1)),
    };
    if relative {
        return (1..=count).rev().map(|i| now - width * i).collect();
    }

    let today = now.with_timezone(tz).date_naive();
    let starts: Vec<DateTime<Utc>> = match period {
        GraphPeriod::Day => {
            let first = (now - Duration::hours(23)).with_timezone(tz);
            let hour = first.clone().duration_trunc(Duration::hours(1));
            let start = hour.unwrap_or(first).with_timezone(&Utc);
            (0..count).map(|i| start + width * i).collect()
        }
        GraphPeriod::Week => (0..count)
            .map(|i| {
                let midnight = (today - Duration::days(6)).and_time(NaiveTime::MIN);
                crate::instant_at(midnight + width * i, tz)
            })
            .collect(),
        GraphPeriod::Month => (0..count)
            .map(|i| crate::day_start(today - Duration::days(29) + width * i, tz))
            .collect(),
    };
    starts
        .into_iter()
        .take_while(|start| *start <= now)
        .collect()
}

fn total_tokens(r: &UsageRecord) -> u64 {
    r.input_tokens + r.output_tokens + r.cache_creation_input_tokens + r.cache_read_input_tokens
}

/// Tokens per bucket, without the records older than the first bucket.
fn bucket_totals(starts: &[DateTime<Utc>], records: &[UsageRecord]) -> Vec<u64> {
    let mut totals = vec![0; starts.len()];
    for r in records {
        let started = starts.partition_point(|start| *start <= r.timestamp);
        if let Some(bucket) = started.checked_sub(1) {
            totals[bucket] += total_tokens(r);
        }
    }
    totals
}

/// A label for the first bucket of each hour, weekday or day, and an empty one for the rest.
fn bucket_labels<Tz: TimeZone>(
    period: &GraphPeriod,
    starts: &[DateTime<Utc>],
    tz: &Tz,
) -> Vec<String>
where
    Tz::Offset: Display,
{
    let mut last = None;
    starts
        .iter()
        .map(|start| {
            let start = start.with_timezone(tz);
            let (unit, format) = match period {
                GraphPeriod::Day => (start.hour(), "%H"),
                GraphPeriod::Week => (start.day(), "%a"),
                GraphPeriod::Month if start.day() == 1 || last.is_none() => (start.day(), "%b %-d"),
                GraphPeriod::Month => (start.day(), "%-d"),
            };
            if last.replace(unit) == Some(unit) {
                String::new()
            } else {
                start.format(format).to_string()
            }
        })
        .collect()
}

/// The chart for a terminal `columns` wide, without the oldest bars when not all fit.
fn chart<Tz: TimeZone>(
    period: &GraphPeriod,
    starts: &[DateTime<Utc>],
    totals: &[u64],
    tz: &Tz,
    columns: u16,
) -> BarChart<'static>
where
    Tz::Offset: Display,
{
    let inside_border = columns.saturating_sub(2);
    let fit = usize::from((inside_border + BAR_GAP) / (BAR_WIDTH + BAR_GAP));
    let skipped = starts.len().saturating_sub(fit);

    let bars: Vec<Bar> = bucket_labels(period, &starts[skipped..], tz)
        .into_iter()
        .zip(&totals[skipped..])
        .map(|(label, &total)| {
            Bar::default()
                .value(total)
                .label(label)
                .style(Style::default().fg(Color::Cyan))
        })
        .collect();

    let title = match period {
        GraphPeriod::Day => "Token usage — last 24 hours (30-min buckets)",
        GraphPeriod::Week => "Token usage — last 7 days (6-hour buckets)",
        GraphPeriod::Month => "Token usage — last 30 days (daily buckets)",
    };
    let mut block = Block::bordered().title(title);
    if skipped > 0 {
        block = block.title_bottom(format!("newest {} of {} buckets", bars.len(), starts.len()));
    }

    BarChart::default()
        .block(block)
        .data(BarGroup::default().bars(&bars))
        .bar_width(BAR_WIDTH)
        .bar_gap(BAR_GAP)
        .value_style(Style::default().fg(Color::White))
        .label_style(Style::default().fg(Color::DarkGray))
}

pub fn render(
    records: &[UsageRecord],
    period: &GraphPeriod,
    relative: bool,
    now: DateTime<Utc>,
) -> Result<()> {
    let starts = bucket_starts(period, relative, now, &Local);
    let totals = bucket_totals(&starts, records);

    let chart_height: u16 = 17; // 15 for bars + 2 for border

    let mut terminal = Terminal::with_options(
        CrosstermBackend::new(stdout()),
        TerminalOptions {
            viewport: Viewport::Inline(chart_height),
        },
    )?;

    terminal.draw(|frame| {
        let area = frame.area();
        frame.render_widget(chart(period, &starts, &totals, &Local, area.width), area);
    })?;

    // Move cursor below the chart
    execute!(stdout(), MoveDown(1))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::test_support::record;
    use crate::tests::{at, hours, REPEATS_AN_HOUR, SKIPS_MIDNIGHT};
    use ratatui::{buffer::Buffer, layout::Rect, widgets::Widget};

    const PERIODS: [GraphPeriod; 3] = [GraphPeriod::Day, GraphPeriod::Week, GraphPeriod::Month];

    /// `now` has a bucket of its own that began at most one bucket width ago.
    fn assert_now_is_in_the_last_bucket(now: DateTime<Utc>, tz: &impl TimeZone) {
        for period in &PERIODS {
            for relative in [false, true] {
                let case = format!("{period:?} relative={relative} {now}");
                let starts = bucket_starts(period, relative, now, tz);
                assert!(starts.is_sorted_by(|a, b| a < b), "{case}");

                let (width, span) = match period {
                    GraphPeriod::Day => (Duration::minutes(30), Duration::hours(24)),
                    GraphPeriod::Week => (Duration::hours(6), Duration::days(7)),
                    GraphPeriod::Month => (Duration::days(1), Duration::days(30)),
                };
                // A clock change makes a local day up to an hour longer.
                let hour = Duration::hours(1);
                let age = now - *starts.last().unwrap();
                assert!(age >= Duration::zero() && age <= width + hour, "{case}");
                assert!(now - starts[0] <= span + hour, "{case}");

                let totals = bucket_totals(&starts, &[record(None, now)]);
                assert_eq!(totals.iter().rposition(|t| *t > 0), Some(starts.len() - 1));
            }
        }
    }

    #[test]
    fn every_period_includes_now() {
        for now in [
            "2026-01-10T00:00:00Z",
            "2026-01-10T00:00:30Z",
            "2026-01-10T05:59:59Z",
            "2026-01-10T06:00:00Z",
            "2026-01-10T12:29:59Z",
            "2026-01-10T12:30:00Z",
            "2026-01-10T23:59:59Z",
        ] {
            for offset in [-8, 0, 14] {
                assert_now_is_in_the_last_bucket(at(now), &hours(offset));
            }
        }
        for minutes in (0..32 * 24 * 60).step_by(15) {
            let now = at("2018-11-03T00:00:30Z") + Duration::minutes(minutes);
            assert_now_is_in_the_last_bucket(now, &SKIPS_MIDNIGHT);
            assert_now_is_in_the_last_bucket(now, &REPEATS_AN_HOUR);
        }

        let now = at("2026-01-10T12:10:00Z");
        for (period, first, last, count) in [
            (
                GraphPeriod::Day,
                "2026-01-09T13:00:00Z",
                "2026-01-10T12:00:00Z",
                47,
            ),
            (
                GraphPeriod::Week,
                "2026-01-04T00:00:00Z",
                "2026-01-10T12:00:00Z",
                27,
            ),
            (
                GraphPeriod::Month,
                "2025-12-12T00:00:00Z",
                "2026-01-10T00:00:00Z",
                30,
            ),
        ] {
            let starts = bucket_starts(&period, false, now, &Utc);
            assert_eq!((starts[0], starts[starts.len() - 1]), (at(first), at(last)));
            assert_eq!(starts.len(), count);
        }
    }

    #[test]
    fn days_keep_their_midnight_and_label_across_a_clock_change() {
        let now = at("2018-11-06T12:00:00Z");
        let labels = |period, starts: &[_]| {
            let labels = bucket_labels(&period, starts, &REPEATS_AN_HOUR);
            labels
                .into_iter()
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        };
        let week = bucket_starts(&GraphPeriod::Week, false, now, &REPEATS_AN_HOUR);
        assert_eq!(week[week.len() - 2], at("2018-11-06T04:00:00Z"));
        assert_eq!(
            labels(GraphPeriod::Week, &week),
            ["Wed", "Thu", "Fri", "Sat", "Sun", "Mon", "Tue"]
        );
        let month = bucket_starts(&GraphPeriod::Month, false, now, &REPEATS_AN_HOUR);
        assert_eq!(month[29], at("2018-11-06T04:00:00Z"));
        assert_eq!(
            labels(GraphPeriod::Month, &month)[23..],
            ["31", "Nov 1", "2", "3", "4", "5", "6"]
        );
    }

    #[test]
    fn records_before_the_first_bucket_are_skipped() {
        let now = at("2026-01-10T12:10:00Z");
        for period in &PERIODS {
            for relative in [false, true] {
                let starts = bucket_starts(period, relative, now, &Utc);
                let before = record(None, starts[0] - Duration::seconds(1));
                let first = record(None, starts[0]);
                let totals = bucket_totals(&starts, &[before, first.clone()]);
                assert_eq!(totals[0], total_tokens(&first));
                assert_eq!(totals.iter().sum::<u64>(), total_tokens(&first));
            }
        }
    }

    #[test]
    fn bars_fit_the_terminal() {
        let starts = bucket_starts(&GraphPeriod::Month, false, at("2026-01-30T12:00:00Z"), &Utc);
        let draw = |columns| {
            let area = Rect::new(0, 0, columns, 17);
            let mut buffer = Buffer::empty(area);
            chart(&GraphPeriod::Month, &starts, &[1; 30], &Utc, columns).render(area, &mut buffer);
            let row = |y| -> String { (1..columns - 1).map(|x| buffer[(x, y)].symbol()).collect() };
            let labels: Vec<String> = row(15).split_whitespace().map(String::from).collect();
            (labels, row(16))
        };

        let (labels, bottom) = draw(60);
        assert_eq!(labels.len(), 14);
        assert_eq!((labels[0].as_str(), labels[13].as_str()), ("Jan", "30"));
        assert!(bottom.starts_with("newest 14 of 30 buckets"), "{bottom}");

        let (labels, bottom) = draw(200);
        assert_eq!(labels.len(), 30);
        assert_eq!((labels[0].as_str(), labels[29].as_str()), ("Jan", "30"));
        assert!(!bottom.contains("newest"), "{bottom}");

        for columns in 2..=60 {
            draw(columns);
        }
    }
}
