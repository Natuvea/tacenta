//! `tacenta qr`: draw a code as a QR code in the terminal, for a phone to
//! scan. `try` and `chat` draw their own; this is for an app's code, so a
//! sample made by `tacenta init` can show the code its computer sign-in
//! gives without a QR library of its own:
//!
//! ```text
//!   tacenta qr 'TACENTA-LINK:...'
//!   node index.mjs | tacenta qr      (the first line that starts TACENTA-LINK:)
//! ```

use std::io::{BufRead as _, Write as _};

use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

/// The code drawn as text: two rows per line, light on dark, with the
/// quiet zone a scanner needs.
pub(crate) fn draw(code: &str) -> Result<String, String> {
    let qr = QrCode::new(code.as_bytes()).map_err(|e| format!("could not draw the code: {e}"))?;
    Ok(qr
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

/// The code from the argument, or else the first line of stdin that holds
/// one (so an app's whole output can be piped in).
pub(crate) fn qr_cmd(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let code = match args.next() {
        Some(code) => code.trim().to_owned(),
        None => std::io::stdin()
            .lock()
            .lines()
            .map_while(Result::ok)
            .find_map(|line| {
                line.find("TACENTA-LINK:")
                    .map(|at| line[at..].trim().to_owned())
            })
            .ok_or("no code: give it as an argument, or pipe in a line with TACENTA-LINK:")?,
    };
    if !code.starts_with("TACENTA-LINK:") {
        return Err("that isn't a Tacenta code (it starts TACENTA-LINK:)".into());
    }
    let drawn: String = draw(&code)?.lines().map(|l| format!("  {l}\n")).collect();
    // A reader that closed early (`| head`) is not an error worth a panic.
    let _ = std::io::stdout().lock().write_all(drawn.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::draw;

    #[test]
    fn a_code_is_drawn_square_with_its_quiet_zone() {
        let drawn = draw("TACENTA-LINK:EXAMPLE").unwrap();
        let lines: Vec<&str> = drawn.lines().collect();
        let width = lines[0].chars().count();
        assert!(lines.iter().all(|l| l.chars().count() == width));
        // Two rows per line, so about half as many lines as columns.
        assert!(lines.len() * 2 >= width && lines.len() * 2 <= width + 2);
    }
}
