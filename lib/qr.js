const jsQR = require("jsqr");
const { PNG } = require("pngjs");

function decodeQrPng(buffer) {
  try {
    const png = PNG.sync.read(buffer);
    const pixels = new Uint8ClampedArray(png.data.buffer, png.data.byteOffset, png.data.length);
    const result = jsQR(pixels, png.width, png.height, { inversionAttempts: "attemptBoth" });
    return result?.data || null;
  } catch {
    return null;
  }
}

function decodeQrDataUrl(dataUrl) {
  const match = String(dataUrl || "").match(/^data:image\/[a-z0-9.+-]+;base64,(.+)$/i);
  if (!match) return null;
  try {
    return decodeQrPng(Buffer.from(match[1], "base64"));
  } catch {
    return null;
  }
}

module.exports = {
  decodeQrDataUrl,
  decodeQrPng,
};
