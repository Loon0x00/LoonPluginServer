"""从本地插件目录生成 Pages 内部文件和下载清单。"""

import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata
import zipfile


MAX_ENTRY_BYTES = 1 << 20
MAX_ASSET_BYTES = 25 << 20
MAX_BUNDLE_BYTES = 32 << 20
MAX_BUNDLE_FILES = 256
PLUGIN_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
METADATA_KEYS = {"#!name": "name", "#!desc": "description", "#!author": "author"}


def read_entry(entry):
    """读取 entry 的原始内容和页面展示字段，检查 UTF-8 和入口大小。"""
    with entry.open("rb") as source:
        data = source.read(MAX_ENTRY_BYTES + 1)
    if not data or len(data) > MAX_ENTRY_BYTES:
        raise ValueError(f"{entry} 的入口文本大小必须在 1 字节到 1 MiB 之间")
    text = data.decode("utf-8-sig")
    if not text.strip() or "\0" in text:
        raise ValueError(f"{entry} 必须是非空的 UTF-8 文本")
    metadata = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition("=")
        if key.strip() in METADATA_KEYS:
            metadata[METADATA_KEYS[key.strip()]] = value.strip()
    return data, metadata


def bundle_files(directory):
    """列出 directory 中可打包的文件，保留相对路径并拒绝冲突。"""
    paths = {}
    files = {}
    for item in sorted(directory.rglob("*")):
        relative = item.relative_to(directory)
        if any(part.startswith(".") for part in relative.parts):
            continue
        name = unicodedata.normalize("NFC", relative.as_posix())
        if (item.is_symlink() or len(name.encode()) > 1024 or "\\" in name or ":" in name or
                any(unicodedata.category(char) == "Cc" for char in name)):
            raise ValueError(f"不支持的资源路径 {item}")
        key = name.casefold()
        if key in paths:
            raise ValueError(f"资源路径大小写冲突 {item} 与 {paths[key]}")
        paths[key] = item
        if item.is_file():
            files[name] = item
        elif not item.is_dir():
            raise ValueError(f"资源必须是普通文件 {item}")
    if "plugin.lpx" not in files:
        raise ValueError(f"{directory} 缺少根目录入口 plugin.lpx")
    if len(files) > MAX_BUNDLE_FILES or sum(path.stat().st_size for path in files.values()) > MAX_BUNDLE_BYTES:
        raise ValueError(f"{directory} 最多包含 256 个文件，解压后总大小最多 32 MiB")
    return files


def write_bundle(directory, destination):
    """将 directory 打包到 destination，固定 ZIP 时间使相同内容得到相同摘要。"""
    files = bundle_files(directory)
    entry = files["plugin.lpx"]
    entry_data, metadata = read_entry(entry)
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, path in files.items():
            info = zipfile.ZipInfo(name)
            archive.writestr(info, entry_data if path == entry else path.read_bytes(),
                             compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    return metadata


def build_catalog(directory, output):
    """从 directory 构建完整发布，返回与 output 内实际文件匹配的清单。"""
    assets = output / "_files"
    assets.mkdir(parents=True)
    catalog = {}
    if not directory.is_dir():
        raise ValueError(f"请先创建 {directory} 并添加插件")
    for source in sorted(directory.iterdir()):
        if source.name.startswith("."):
            continue
        if source.is_symlink():
            raise ValueError(f"不支持符号链接 {source}")
        if source.is_dir():
            plugin_id, plugin_format = source.name, "bundle-v1"
        elif source.suffix == ".lpx" and source.is_file():
            plugin_id, plugin_format = source.stem, "text-v1"
        else:
            raise ValueError(f"请使用 .lpx 单文件或插件目录 {source}")
        if not PLUGIN_ID.fullmatch(plugin_id) or plugin_id in catalog:
            raise ValueError(f"插件 ID 重复或格式无效 {plugin_id}")

        name = plugin_id + ".lpx"
        destination = assets / name
        if plugin_format == "bundle-v1":
            metadata = write_bundle(source, destination)
        else:
            data, metadata = read_entry(source)
            destination.write_bytes(data)
        size = destination.stat().st_size
        if size > MAX_ASSET_BYTES:
            raise ValueError(f"{source} 打包后超过 Pages 单文件 25 MiB 上限")
        catalog[plugin_id] = {
            "path": "/" + name,
            "assetPath": "/_files/" + name,
            "pluginFormat": plugin_format,
            "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
            "size": size,
            "name": metadata.get("name") or plugin_id,
            "description": metadata.get("description", ""),
            "author": metadata.get("author", ""),
        }
    return list(catalog.values())


if __name__ == "__main__":
    try:
        print(json.dumps(build_catalog(Path(sys.argv[1]), Path(sys.argv[2]))))
    except (OSError, ValueError) as error:
        sys.exit(f"插件打包失败。{error}")
