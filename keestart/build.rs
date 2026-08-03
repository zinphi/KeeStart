//! Build script: generate platform icons (`KeeStartLogo.icns`, `.ico`, `.png`)
//! from the source `KeeStartLogo.png` at the workspace root.
//!
//! Uses pure-Rust crates — no `sips`, `iconutil`, or Python required.
//! Runs on every host OS and produces all three icon formats.

use std::fs;
use std::io::BufWriter;
use std::path::PathBuf;

fn main() {
    // Source PNG at workspace root.
    let manifest_dir = PathBuf::from(std::env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("..").join("KeeStartLogo.png");

    println!("cargo:rerun-if-changed={}", src.display());

    let png_bytes = match fs::read(&src) {
        Ok(b) => b,
        Err(e) => {
            println!("cargo:warning=build.rs: cannot read {}: {e}", src.display());
            return;
        }
    };

    let img = match image::load_from_memory(&png_bytes) {
        Ok(i) => i.to_rgba8(),
        Err(e) => {
            println!("cargo:warning=build.rs: cannot decode icon: {e}");
            return;
        }
    };

    // Downscale to 512×512 and save as PNG for embedding (window icon, Linux).
    let resized = image::imageops::resize(&img, 512, 512, image::imageops::FilterType::Lanczos3);
    let mut png_out: Vec<u8> = Vec::new();
    {
        let encoder = image::codecs::png::PngEncoder::new(&mut png_out);
        if let Err(e) = image::DynamicImage::ImageRgba8(resized).write_with_encoder(encoder) {
            println!("cargo:warning=build.rs: cannot encode 512px PNG: {e}");
        }
    }
    let png_dest = manifest_dir.join("KeeStartLogo.png");
    if let Err(e) = fs::write(&png_dest, &png_out) {
        println!(
            "cargo:warning=build.rs: cannot write {}: {e}",
            png_dest.display()
        );
    }

    // ── macOS .icns ──────────────────────────────────────────────────
    gen_icns(&manifest_dir, &img);

    // ── Windows .ico ─────────────────────────────────────────────────
    gen_ico(&manifest_dir, &img);
    embed_windows_icon(&manifest_dir);
}

/// Embed the generated `KeeStartLogo.ico` into the Windows executable's
/// resources so the app shows the KeeStart logo in Explorer, the taskbar,
/// Alt-Tab, and anywhere the exe's icon is used. No-op on non-Windows.
///
/// Uses `winres` (which invokes the MSVC `rc.exe` resource compiler — already
/// available because the project builds with the MSVC toolchain on Windows).
fn embed_windows_icon(manifest_dir: &std::path::Path) {
    #[cfg(target_os = "windows")]
    {
        let ico = manifest_dir.join("KeeStartLogo.ico");
        if !ico.is_file() {
            // Non-fatal: the app still builds; it just keeps the default icon.
            println!(
                "cargo:warning=build.rs: {} not found — skipping icon embed",
                ico.display()
            );
            return;
        }
        let mut res = winres::WindowsResource::new();
        res.set_icon(&ico.to_string_lossy())
            .set("ProductName", "KeeStart")
            .set("FileDescription", "KeeStart - passwordless KeePassXC login");
        if let Err(e) = res.compile() {
            // Non-fatal: a resource-compiler failure shouldn't break the build.
            println!("cargo:warning=build.rs: failed to embed Windows icon: {e}");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = manifest_dir;
    }
}

/// Generate `KeeStartLogo.icns` from the source RGBA image.
fn gen_icns(out_dir: &std::path::Path, src: &image::RgbaImage) {
    let dest = out_dir.join("KeeStartLogo.icns");

    let mut family = icns::IconFamily::new();

    let sizes: &[(icns::IconType, u32)] = &[
        (icns::IconType::RGB24_16x16, 16),
        (icns::IconType::RGB24_32x32, 32),
        (icns::IconType::RGB24_128x128, 128),
        (icns::IconType::RGBA32_64x64, 64),
        (icns::IconType::RGBA32_256x256, 256),
        (icns::IconType::RGBA32_512x512, 512),
    ];

    // For each standard macOS icon size, resize the source image with Lanczos3
    // filtering, wrap it in an `icns::Image`, and add it to the icon family.
    for &(icon_type, size) in sizes {
        // Downscale/upscale to the target size.
        let resized =
            image::imageops::resize(src, size, size, image::imageops::FilterType::Lanczos3);
        // Create the icns Image from the raw RGBA pixel data.
        let icns_image =
            icns::Image::from_data(icns::PixelFormat::RGBA, size, size, resized.into_raw());
        let icns_image = match icns_image {
            Ok(img) => img,
            Err(e) => {
                println!("cargo:warning=build.rs: icns from_data failed: {e}");
                continue; // Skip this size on error; try remaining sizes.
            }
        };
        // Add the resized icon to the family under its OSType identifier.
        if let Err(e) = family.add_icon_with_type(&icns_image, icon_type) {
            println!(
                "cargo:warning=build.rs: failed to add icns icon {:?}: {e}",
                icon_type
            );
        }
    }

    let file = match fs::File::create(&dest) {
        Ok(f) => f,
        Err(e) => {
            println!(
                "cargo:warning=build.rs: cannot create {}: {e}",
                dest.display()
            );
            return;
        }
    };
    if let Err(e) = family.write(BufWriter::new(file)) {
        println!(
            "cargo:warning=build.rs: cannot write {}: {e}",
            dest.display()
        );
    }
}

/// Generate `KeeStartLogo.ico` from the source RGBA image (embedded PNG entry).
///
/// Windows ICO files support embedded PNG entries, which is the modern and
/// size-efficient approach. We include a single 256×256 entry.
fn gen_ico(out_dir: &std::path::Path, src: &image::RgbaImage) {
    let dest = out_dir.join("KeeStartLogo.ico");

    // Downscale to 256×256 for the .ico entry.
    let resized = image::imageops::resize(src, 256, 256, image::imageops::FilterType::Lanczos3);

    let icon_image =
        ico::IconImage::from_rgba_data(resized.width(), resized.height(), resized.into_raw());

    let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
    // Encode the RGBA image as a PNG entry inside the ICO directory.
    // This is the modern approach (vs BMP entries) and gives smaller files.
    match ico::IconDirEntry::encode_as_png(&icon_image) {
        Ok(entry) => icon_dir.add_entry(entry),
        Err(e) => {
            // Non-fatal: the .ico just won't be written this build.
            println!("cargo:warning=build.rs: ico encode_as_png failed: {e}");
            return;
        }
    }

    let file = match fs::File::create(&dest) {
        Ok(f) => f,
        Err(e) => {
            println!(
                "cargo:warning=build.rs: cannot create {}: {e}",
                dest.display()
            );
            return;
        }
    };
    if let Err(e) = icon_dir.write(BufWriter::new(file)) {
        println!(
            "cargo:warning=build.rs: cannot write {}: {e}",
            dest.display()
        );
    }
}
