//! The elephant in its jar beside the title, resting most of the time and
//! playing one of its clips now and then or when clicked.

use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;

const STILL: &str = include_str!("mascot/still.svg");

const CLIPS: [&str; 4] = [
    include_str!("mascot/climb.svg"),
    include_str!("mascot/leap.svg"),
    include_str!("mascot/peek.svg"),
    include_str!("mascot/shake.svg"),
];

/// Must match the `animation-delay` step the clips were drawn with.
const FRAMES_PER_SECOND: u32 = 12;

const SHORTEST_REST_MILLIS: u32 = 8_000;
const LONGEST_REST_MILLIS: u32 = 24_000;

/// The elephant, playing a random clip after each random rest and on click.
#[component]
pub fn Mascot() -> Element {
    let playing = use_signal(|| None::<&'static str>);
    use_future(move || async move {
        loop {
            TimeoutFuture::new(
                random_below(LONGEST_REST_MILLIS - SHORTEST_REST_MILLIS) + SHORTEST_REST_MILLIS,
            )
            .await;
            if playing.peek().is_none() {
                play(playing).await;
            }
        }
    });
    rsx! {
        button {
            class: "mascot",
            r#type: "button",
            title: "Wake the elephant",
            "aria-label": "Play an animation of the rlsish elephant",
            onclick: move |_| {
                if playing.peek().is_none() {
                    spawn(play(playing));
                }
            },
            dangerous_inner_html: playing().unwrap_or(STILL),
        }
    }
}

/// Shows a random clip for as long as it plays. Callers start it only while
/// nothing plays, so two plays never overlap.
async fn play(mut playing: Signal<Option<&'static str>>) {
    let clip = CLIPS[usize::try_from(random_below(4)).expect("an index below four fits a usize")];
    playing.set(Some(clip));
    TimeoutFuture::new(play_millis(clip)).await;
    playing.set(None);
}

/// How long `clip` plays, one frame per `<g>`.
fn play_millis(clip: &str) -> u32 {
    let frames =
        u32::try_from(clip.matches("<g").count()).expect("a clip holds a few dozen frames");
    frames * 1000 / FRAMES_PER_SECOND
}

/// A uniformly random whole number in `0..bound`.
fn random_below(bound: u32) -> u32 {
    let span = f64::from(bound);
    let offset = (js_sys::Math::random() * span).floor();
    debug_assert!(
        (0.0..span).contains(&offset),
        "Math.random() lies in [0, 1)"
    );
    // Lossless: the floor of a value in [0, bound) is a whole number below a u32.
    offset as u32
}
