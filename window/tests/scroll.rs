//! How long a frame of the scrolling list takes, by part: the event (and the
//! layout it asks for), recording the drawing, and the software renderer's
//! pixels, at a laptop's panel (2880 × 1800 at 1.8, a 120 Hz screen: 8.3 ms a
//! frame). Prints, asserts nothing about time (CI machines vary):
//!
//!     cargo test --profile fast --test scroll -- --ignored --nocapture

mod common;

use std::time::{Duration, Instant};

use common::*;
use ewe::iced::advanced::renderer::Style;
use ewe::iced::{Color, Event, Point, Rectangle, Size, mouse, window};
use iced_graphics::Viewport;
use iced_graphics::damage;
use iced_runtime::user_interface::{Cache, UserInterface};
use iced_tiny_skia::Layer;
use safe_window::back::Item;
use safe_window::demo::Demo;

const PHYSICAL: Size<u32> = Size {
    width: 2880,
    height: 1800,
};
const SCALE: f32 = 1.8;
const FRAMES: usize = 240;

fn many(seed: &[Item], n: usize) -> Vec<Item> {
    let logins: Vec<&Item> = seed.iter().collect();
    (0..n)
        .map(|i| {
            let mut it = logins[i % logins.len()].clone();
            it.id = format!("bench-{i}");
            it.title = format!("{} {i}", it.title);
            it
        })
        .collect()
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn at(v: &mut [f64], q: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * q) as usize]
}

fn run(n: usize) {
    let tap = Tap::new(Demo::for_scene("main", true));
    let mut runner = Runner::new();
    let mut safe = started(&tap, &mut runner);
    safe.cx.items = many(&safe.cx.items.clone(), n);

    let _pin = ewe::test::dark();
    let viewport = Viewport::with_physical_size(PHYSICAL, SCALE);
    let size = viewport.logical_size();
    let mut renderer: ewe::Renderer = iced_renderer::fallback::Renderer::Secondary(
        iced_tiny_skia::Renderer::new(ewe::font::SANS, ewe::iced::Pixels(13.0)),
    );
    let theme = ewe::theme::Theme::default();
    let mut pixels = tiny_skia::Pixmap::new(PHYSICAL.width, PHYSICAL.height).unwrap();
    let mut mask = tiny_skia::Mask::new(PHYSICAL.width, PHYSICAL.height).unwrap();
    let mut clipboard = ewe::iced::advanced::clipboard::Null;
    let mut messages = Vec::new();
    let mut last: Vec<Layer> = Vec::new();

    let mut ui = UserInterface::build(safe.view(size), size, Cache::new(), &mut renderer);
    // over the list: the rail, then the list's middle
    let cursor = mouse::Cursor::Available(Point::new(360.0, 500.0));
    let (mut event, mut record, mut raster, mut whole, mut px) =
        (vec![], vec![], vec![], vec![], 0.0f64);
    for f in 0..FRAMES + 10 {
        let t0 = Instant::now();
        let wheel = Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Pixels {
                x: 0.0,
                y: if f < FRAMES / 2 { -37.0 } else { 37.0 },
            },
        });
        let _ = ui.update(
            &[wheel],
            cursor,
            &mut renderer,
            &mut clipboard,
            &mut messages,
        );
        let _ = ui.update(
            &[Event::Window(
                window::Event::RedrawRequested(Instant::now()),
            )],
            cursor,
            &mut renderer,
            &mut clipboard,
            &mut messages,
        );
        let t1 = Instant::now();
        ui.draw(
            &mut renderer,
            &theme,
            &Style {
                text_color: Color::WHITE,
            },
            cursor,
        );
        let t2 = Instant::now();
        let iced_renderer::fallback::Renderer::Secondary(r) = &mut renderer else {
            unreachable!()
        };
        let bg = Color::BLACK;
        let full = Rectangle::with_size(size);
        let mut dmg = if last.is_empty() {
            vec![full]
        } else {
            damage::group(
                damage::diff(&last, r.layers(), |l| vec![l.bounds], Layer::damage),
                full,
            )
        };
        if dmg.len() > 8 {
            dmg = vec![dmg.iter().skip(1).fold(dmg[0], |a, b| a.union(b))];
        }
        last = r.layers().to_vec();
        r.draw(&mut pixels.as_mut(), &mut mask, &viewport, &dmg, bg);
        let t3 = Instant::now();
        // the first frames fill the glyph and icon caches
        if f >= 10 {
            event.push(ms(t1 - t0));
            record.push(ms(t2 - t1));
            raster.push(ms(t3 - t2));
            whole.push(ms(t3 - t0));
            px += dmg.iter().map(|d| (d.width * d.height) as f64).sum::<f64>();
        }
    }
    println!(
        "{n:>5} items: frame median {:.1} p95 {:.1} max {:.1} ms  (event+layout {:.1}, record {:.1}, raster {:.1}; {:.0}k logical px; {} messages)",
        at(&mut whole, 0.5),
        at(&mut whole, 0.95),
        at(&mut whole, 1.0),
        at(&mut event, 0.5),
        at(&mut record, 0.5),
        at(&mut raster, 0.5),
        px / FRAMES as f64 / 1000.0,
        messages.len(),
    );
}

#[test]
#[ignore = "a measurement, run by hand"]
fn a_frame_of_the_scrolling_list() {
    for n in [60, 190, 250, 1000, 5000] {
        run(n);
    }
}
