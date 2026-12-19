import { execFileSync } from "node:child_process";
import { lstatSync } from "node:fs";
import { copyFile, cp, lstat, mkdtemp, readFile, rename, rm } from "node:fs/promises";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const source = fileURLToPath(new URL(".", import.meta.url));
const publicDirs = ["rules", "scripts", "icons", "configs"];

/**
 * 跳过隐藏文件和隐藏目录，拒绝通过符号链接发布目录外的私有资源。
 * @param {string} path 待复制的公开资源路径，包含各公开目录本身。
 * @returns {Promise<boolean>} 是否将该文件或目录复制到发布目录。
 */
async function includePublicAsset(path) {
  if (basename(path).startsWith(".")) {
    return false;
  }
  const entry = await lstat(path);
  if (entry.isDirectory() || entry.isFile()) {
    return true;
  }
  throw new Error(`公开资源只支持普通文件和目录，不支持符号链接：${path}`);
}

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
  const entries = ["_worker.js", "_routes.json", "_files"];
  for (const name of publicDirs) {
    const directory = join(source, name);
    const entry = lstatSync(directory, { throwIfNoEntry: false });
    if (!entry) {
      continue;
    }
    if (!entry.isDirectory()) {
      throw new Error(`公开目录必须是实际目录，不支持普通文件或符号链接：${directory}`);
    }
    await cp(directory, join(output, name), { recursive: true, filter: includePublicAsset });
    entries.push(name);
  }
  const archive = join(staging, "dist.zip");
  execFileSync("python3", ["-m", "zipfile", "-c", archive, ...entries],
    { cwd: output, stdio: "inherit" });
  await rm(join(source, "dist"), { recursive: true, force: true });
  await rename(output, join(source, "dist"));
  await rename(archive, join(source, "dist.zip"));
  console.log(`已打包 ${JSON.parse(catalog).length} 个插件。部署目录为 dist，后台上传文件为 dist.zip。`);
} finally {
  await rm(staging, { recursive: true, force: true });
}
