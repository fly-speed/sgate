// Artwork regeneration only. Normal Windows builds use the checked-in resources.
// npm install --no-save --package-lock=false @resvg/resvg-js@2.6.2 sharp@0.34.3
// node scripts/windows-icon.cjs && GOOS=windows go generate ./cmd/sgate-control
const fs = require("node:fs");
const path = require("node:path");
const sharp = require("sharp");
const { Resvg } = require("@resvg/resvg-js");

const assets = path.join(__dirname, "../cmd/sgate-control/assets");
const svg = fs.readFileSync(path.join(assets, "sgate.svg"), "utf8");
const sizes = [16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 60, 64, 72, 80, 96, 128, 144, 192, 256];

async function render(size) {
  // Keep the two dots and shield visible at taskbar and tray sizes.
  const small = size <= 20;
  const source = size > 32 ? svg : svg
    .replace('stroke-width="12"', 'stroke-width="' + (small ? 17 : 14) + '"')
    .replaceAll('r="8.5"', 'r="' + (small ? 12 : 10) + '"')
    .replace("translate(128 121)", "translate(128 121) scale(1.04)");
  const raster = new Resvg(source, { fitTo: { mode: "width", value: size * 8 } });
  return sharp(raster.render().asPng()).resize(size, size).png().toBuffer();
}

async function main() {
  const directory = Buffer.alloc(6 + 16 * sizes.length);
  directory.writeUInt16LE(1, 2); // ICO
  directory.writeUInt16LE(sizes.length, 4);
  const frames = [];
  let offset = directory.length;
  for (const size of sizes) {
    const png = await render(size);
    const i = 6 + 16 * frames.length;
    directory[i] = directory[i + 1] = size % 256; // 0 represents 256 pixels.
    directory.writeUInt16LE(1, i + 4);
    directory.writeUInt16LE(32, i + 6);
    directory.writeUInt32LE(png.length, i + 8);
    directory.writeUInt32LE(offset, i + 12);
    frames.push(png);
    offset += png.length;
  }
  fs.writeFileSync(path.join(assets, "sgate.png"), frames.at(-1));
  fs.writeFileSync(path.join(assets, "sgate-taiji.ico"), Buffer.concat([directory, ...frames]));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
