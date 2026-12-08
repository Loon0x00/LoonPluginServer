import { execFileSync } from "node:child_process";
import { copyFile, mkdtemp, readFile, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const source = fileURLToPath(new URL(".", import.meta.url));
const staging = await mkdtemp(join(source, ".build-"));
const output = join(staging, "dist");
try {
  const catalog = execFileSync("python3", [join(source, "package_plugins.py"), join(source, "plugins"), output],
    { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  const appleRoot = await readFile(join(source, "apple-app-attestation-root.pem"), "utf8");
  await build({
    entryPoints: [join(source, "_worker.mjs")],
    outfile: join(output, "_worker.js"),
    platform: "browser",
    format: "esm",
    bundle: true,
    minify: true,
    loader: { ".html": "text" },
    target: "es2022",
    define: {
      __LOON_APP_ATTEST_ROOT__: JSON.stringify(appleRoot),
      __LOON_PLUGIN_CATALOG__: catalog.trim(),
    },
  });
  await copyFile(join(source, "_routes.json"), join(output, "_routes.json"));
  const archive = join(staging, "dist.zip");
  execFileSync("python3", ["-m", "zipfile", "-c", archive, "_worker.js", "_routes.json", "_files"],
    { cwd: output, stdio: "inherit" });
  await rm(join(source, "dist"), { recursive: true, force: true });
  await rename(output, join(source, "dist"));
  await rename(archive, join(source, "dist.zip"));
  console.log(`已打包 ${JSON.parse(catalog).length} 个插件。部署目录为 dist，后台上传文件为 dist.zip。`);
} finally {
  await rm(staging, { recursive: true, force: true });
}
