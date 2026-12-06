import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = process.cwd(); // `npm test` runs from operator_ui/
const staticDir = join(root, "../control_plane/src/operator_app/static");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

describe("rendering rules (source)", () => {
  const sources = walk(join(root, "src")).filter((f) => /\.(tsx?|css)$/.test(f));
  const code = sources.filter((f) => /\.tsx?$/.test(f)).map((f) => [f, readFileSync(f, "utf8")] as const);

  it("never writes server data as HTML or evaluates strings", () => {
    const banned = /innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|document\.write|\beval\(|new Function\(/;
    for (const [file, text] of code) {
      const stripped = text.replace(/\/\/.*$/gm, "");
      expect(stripped, file).not.toMatch(banned);
    }
  });

  it("has no link addon, no external URLs and no inline style attributes", () => {
    for (const [file, text] of code) {
      expect(text.replace(/\/\/.*$/gm, ""), file).not.toMatch(/addon-web-links|WebLinksAddon|addon-image|addon-clipboard/);
      expect(text.replace(/\/\/.*$/gm, ""), file).not.toMatch(/https?:\/\/(?!localhost|evil\.example|example\.com)/);
      expect(text, file).not.toMatch(/\sstyle=\{/);
    }
  });

  it("loads no remote fonts or stylesheets", () => {
    for (const file of sources.filter((f) => f.endsWith(".css"))) {
      expect(readFileSync(file, "utf8"), file).not.toMatch(/https?:\/\//);
    }
  });
});

describe("built output (committed under control_plane/src/operator_app/static)", () => {
  it("index.html has no inline script or style", () => {
    const html = readFileSync(join(staticDir, "index.html"), "utf8");
    expect(html).not.toMatch(/<style/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    for (const tag of html.match(/<script\b[^>]*>/gi) ?? []) expect(tag).toMatch(/\ssrc="\/static\//);
    expect(html).not.toMatch(/<script[^>]*>[^<]+<\/script>/i);
  });

  it("references only same-origin assets and ships the fonts with their licenses", () => {
    const css = readFileSync(join(staticDir, "app.css"), "utf8");
    expect(css).not.toMatch(/https?:\/\//);
    const fonts = readdirSync(join(staticDir, "fonts"));
    for (const family of ["Cormorant-SC", "Cormorant-Garamond", "Oswald", "IBM-Plex-Sans-Condensed", "IBM-Plex-Mono"]) {
      expect(fonts).toContain(`OFL-${family}.txt`);
    }
    for (const [, name] of css.matchAll(/url\(\/static\/fonts\/([^)]+)\)/g)) expect(fonts).toContain(name);
  });

  it("the mock server's CSP equals the control plane's", () => {
    const guard = readFileSync(join(root, "../control_plane/src/operator_app/guard.py"), "utf8");
    const block = guard.match(/CONTENT_SECURITY_POLICY = \(([\s\S]*?)\)\n/)?.[1] ?? "";
    const real = [...block.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("");
    const mock = readFileSync(join(root, "e2e/mock-server.mjs"), "utf8");
    const mockBlock = mock.match(/const CSP =([\s\S]*?);\n/)?.[1] ?? "";
    const fake = [...mockBlock.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("");
    expect(real).toContain("default-src 'self'");
    expect(fake).toBe(real);
  });

  it("the permissions policy allows clipboard-read for the page only, and the mock sends the same", () => {
    const guard = readFileSync(join(root, "../control_plane/src/operator_app/guard.py"), "utf8");
    const real = guard.match(/\(b"permissions-policy", b"([^"]*)"\)/)?.[1] ?? "";
    const mock = readFileSync(join(root, "e2e/mock-server.mjs"), "utf8");
    const fake = mock.match(/"permissions-policy": "([^"]*)"/)?.[1] ?? "";
    expect(real).toContain("clipboard-read=(self)");
    expect(real).not.toMatch(/clipboard-write/); // the default (self) is enough for the operator's own Copy
    expect(fake).toBe(real);
  });

  it("ships the web app manifest and its icons, all same-origin", () => {
    const html = readFileSync(join(staticDir, "index.html"), "utf8");
    expect(html).toContain('<link rel="manifest" href="/static/manifest.webmanifest">');
    const manifest = JSON.parse(readFileSync(join(staticDir, "manifest.webmanifest"), "utf8")) as {
      display: string;
      start_url: string;
      scope: string;
      icons: { src: string }[];
    };
    expect(manifest).toMatchObject({ display: "standalone", start_url: "/", scope: "/" });
    for (const icon of manifest.icons) {
      expect(icon.src).toMatch(/^\/static\/icons\//);
      expect(statSync(join(staticDir, icon.src.replace("/static/", ""))).size).toBeGreaterThan(0);
    }
  });
});
