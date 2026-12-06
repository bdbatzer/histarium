// Fails if the committed build output differs from what the sources build to (run in CI / before committing).
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const static_ = fileURLToPath(new URL("../../control_plane/src/operator_app/static", import.meta.url));
execFileSync("npx", ["vite", "build"], { stdio: "inherit" });
const status = execFileSync("git", ["status", "--porcelain", "--", static_], { encoding: "utf8" });
if (status.trim()) {
  console.error("control_plane/src/operator_app/static is out of date; run `npm run build` and commit:\n" + status);
  process.exit(1);
}
console.log("static output is up to date");
