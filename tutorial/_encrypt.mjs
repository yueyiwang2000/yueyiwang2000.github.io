// Run with Node 18+ from the repository root:
//   node tutorial/_encrypt.mjs ~/private/tutorial.html
// Keep the trusted HTML fragment outside this website. Include only the content
// below the Tutorial heading. Files linked by the fragment are not encrypted.
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { sep } from "node:path";
import { pbkdf2Sync, randomBytes, createCipheriv } from "node:crypto";
import { createInterface } from "node:readline/promises";

async function encrypt(html) {
  if (!process.stdin.isTTY) throw new Error("Run this command in a terminal.");
  // No output stream is attached, so typed passwords are not echoed.
  const input = createInterface({ input: process.stdin, terminal: true });
  let password;
  try {
    process.stderr.write("Tutorial password: ");
    password = await input.question("");
    process.stderr.write("\nConfirm password: ");
    if (!password || password !== await input.question("")) {
      throw new Error("Enter the same nonempty password twice.");
    }
  } finally {
    input.close();
    process.stderr.write("\n");
  }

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

if (process.argv.length !== 3) throw new Error("Expected a private HTML fragment path.");
const source = realpathSync(process.argv[2]);
const root = realpathSync(new URL("../", import.meta.url));
if (source.startsWith(root + sep)) throw new Error("Keep the source outside this website.");

const page = new URL("index.html", import.meta.url);
const template = readFileSync(page, "utf8");
const slot = /(<script id="tutorial-data" type="application\/json">)[^<]*(<\/script>)/;
if (!slot.test(template)) throw new Error("Missing encrypted data block.");
const html = readFileSync(source, "utf8");
if (!html.trim()) throw new Error("The HTML fragment is empty.");
const encrypted = await encrypt(html);
writeFileSync(page, template.replace(slot, "$1" + encrypted + "$2"));
console.log("Updated tutorial/index.html.");
