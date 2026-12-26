// Run with Node 18+ from the repository root:
//   node tutorial/_encrypt.mjs ~/private/tutorial.html
//   node tutorial/_encrypt.mjs --extract ~/private/tutorial.html
// Keep the complete, self-contained HTML document outside the website.
// Extraction only creates a new private file. External resources have no protection.
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { sep, basename, dirname, resolve } from "node:path";
import { pbkdf2Sync, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { createInterface } from "node:readline/promises";

async function askPassword(confirm) {
  if (!process.stdin.isTTY) throw new Error("Run this command in a terminal.");
  // No output stream is attached, so typed passwords are not echoed.
  const input = createInterface({ input: process.stdin, terminal: true });
  let password;
  try {
    process.stderr.write("Tutorial password: ");
    password = await input.question("");
    if (!confirm && password) return password;
    process.stderr.write("\nConfirm password: ");
    if (!password || password !== await input.question("")) {
      throw new Error("Enter the same nonempty password twice.");
    }
  } finally {
    input.close();
    process.stderr.write("\n");
  }

  return password;
}

async function encrypt(html) {
  const password = await askPassword(true);
  const iterations = 600000;
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(html), cipher.final(), cipher.getAuthTag()]);
  return JSON.stringify({
    iterations,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    data: data.toString("base64"),
  });
}

const extracting = process.argv.length === 4 && process.argv[2] === "--extract";
if (!extracting && process.argv.length !== 3) throw new Error("Expected [--extract] PRIVATE_HTML_PATH.");
const arg = resolve(process.argv.at(-1));
const source = extracting ? resolve(realpathSync(dirname(arg)), basename(arg)) : realpathSync(arg);
const root = realpathSync(new URL("../", import.meta.url));
if (source === root || source.startsWith(root + sep)) throw new Error("Keep the source outside this website.");

const page = new URL("index.html", import.meta.url);
const template = readFileSync(page, "utf8");
const slot = /(<script id="tutorial-data" type="application\/json">)([^<]*)(<\/script>)/;
const match = template.match(slot);
if (!match) throw new Error("Missing encrypted data block.");

if (extracting) {
  const {iterations, salt, iv, data} = JSON.parse(match[2]);
  const bytes = (s) => Buffer.from(s, "base64");
  const key = pbkdf2Sync(await askPassword(false), bytes(salt), iterations, 32, "sha256");
  const buffer = bytes(data);
  const cipher = createDecipheriv("aes-256-gcm", key, bytes(iv));
  cipher.setAuthTag(buffer.subarray(-16));
  const html = Buffer.concat([cipher.update(buffer.subarray(0, -16)), cipher.final()]);
  writeFileSync(source, html, {flag: "wx", mode: 0o600});
  console.log("Wrote private tutorial source.");
} else {
  const html = readFileSync(source, "utf8");
  if (!html.trim()) throw new Error("The HTML document is empty.");
  const encrypted = await encrypt(html);
  writeFileSync(page, template.replace(slot, () => match[1] + encrypted + match[3]));
  console.log("Updated tutorial/index.html.");
}
