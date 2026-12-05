const publisher = document.querySelector('[data-publish]');
const tabs = publisher.querySelector('[data-tabs]');
const tabButtons = Array.from(tabs.querySelectorAll('[data-mode]'));
const panels = Array.from(publisher.querySelectorAll('[data-mode-panel]'));

// 切换输入方式并同步键盘焦点及辅助技术状态。
function selectMode(mode) {
  for (const button of tabButtons) {
    const selected = button.dataset.mode === mode;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
  }
  for (const panel of panels) {
    panel.hidden = panel.dataset.modePanel !== mode;
  }
}

for (const button of tabButtons) {
  button.addEventListener('click', () => selectMode(button.dataset.mode));
  button.addEventListener('keydown', (event) => {
    const active = tabButtons.indexOf(button);
    const choices = {ArrowRight: (active + 1) % tabButtons.length, ArrowLeft: (active + tabButtons.length - 1) % tabButtons.length,
      Home: 0, End: tabButtons.length - 1};
    if (!Object.hasOwn(choices, event.key)) return;
    event.preventDefault();
    const next = tabButtons[choices[event.key]];
    selectMode(next.dataset.mode);
    next.focus();
  });
}
for (const panel of panels) {
  panel.setAttribute('role', 'tabpanel');
  panel.setAttribute('aria-labelledby', `tab-${panel.dataset.modePanel}`);
}
selectMode(publisher.dataset.currentMode);
tabs.hidden = false;

const folderForm = document.getElementById('panel-folder');
const folderInput = folderForm.querySelector('input[type=file]');
const folderDrop = document.getElementById('folder-drop');
const folderStatus = document.getElementById('folder-status');
const folderPreviewTitle = document.getElementById('folder-preview-title');
const folderPreviewTree = document.getElementById('folder-preview-tree');
const folderExample = folderPreviewTree.textContent;
let folderFiles = [];
let folderSelection = 0;
let readingFolder = false;

/**
 * 根据文件相对路径生成目录树，保留不同目录中的同名文件。
 * @param {{path: string}[]} files 当前选中的文件路径，包含所选文件夹名。
 * @returns {string} 逐行显示文件夹和文件的预览文本。
 */
function buildFolderTree(files) {
  const root = new Map();
  for (const {path} of files) {
    const parts = path.split('/');
    const name = parts.pop();
    let entries = root;
    for (const part of parts) {
      const directory = `${part}/`;
      if (!entries.has(directory)) {
        entries.set(directory, new Map());
      }
      entries = entries.get(directory);
    }
    entries.set(name, null);
  }

  const lines = [];
  /**
   * 将同级文件和目录写入预览，子目录沿用上一级的缩进和连接线。
   * @param {Map} entries 当前层中的文件与子目录。
   * @param {string} indent 当前层的连接线和缩进。
   * @param {boolean} atRoot 是否在所选文件夹名称所在的最外层。
   */
  function appendLines(entries, indent, atRoot) {
    const sorted = Array.from(entries).sort(([left], [right]) => left.localeCompare(right));
    for (const [index, [name, children]] of sorted.entries()) {
      const last = index === sorted.length - 1;
      const branch = last ? '└── ' : '├── ';
      lines.push(atRoot ? name : indent + branch + name);
      if (children) {
        const nextIndent = atRoot ? '' : indent + (last ? '    ' : '│   ');
        appendLines(children, nextIndent, false);
      }
    }
  }
  appendLines(root, '', true);
  return lines.join('\n');
}

/**
 * 显示选择或读取状态，错误提示与普通状态使用不同样式。
 * @param {string} message 要显示的提示。
 * @param {boolean} error 是否为错误提示。
 */
function setFolderStatus(message, error = false) {
  folderStatus.textContent = message;
  folderStatus.toggleAttribute('data-error', error);
}

/**
 * 保存本次选择，同时更新预览与提交使用的文件路径。
 * @param {{file: File, path: string}[]} files 本次选择的文件，空列表恢复示例。
 */
function updateFolderSelection(files) {
  folderFiles = files;
  readingFolder = false;
  setFolderStatus(files.length ? `已选择 ${files.length} 个文件。` : '');
  folderPreviewTitle.textContent = files.length ? '已选文件夹结构' : '文件夹示例';
  folderPreviewTree.textContent = files.length ? buildFolderTree(files) : folderExample;
}

/**
 * 分批读取拖入目录及其子目录。相对路径保留顶层文件夹名，供服务端解析上传内容。
 * @param {FileSystemDirectoryEntry} directory 待读取的目录。
 * @param {{file: File, path: string}[]} files 收集到的文件和路径。
 */
async function readDroppedFolder(directory, files) {
  const reader = directory.createReader();
  for (;;) {
    const entries = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
    if (!entries.length) {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory) {
        await readDroppedFolder(entry, files);
      } else if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        files.push({file, path: entry.fullPath.slice(1)});
      }
    }
  }
}

folderDrop.addEventListener('click', () => {
  if (!('webkitdirectory' in folderInput)) {
    setFolderStatus('当前浏览器无法选择文件夹，请尝试拖入。', true);
    return;
  }
  folderInput.value = '';
  folderInput.click();
});
folderInput.addEventListener('change', () => {
  folderSelection++;
  const files = Array.from(folderInput.files, (file) => ({file, path: file.webkitRelativePath || ''}));
  if (files.some(({path}) => !path.includes('/'))) {
    updateFolderSelection([]);
    setFolderStatus('请选中整个文件夹，也可以将文件夹拖到上方。', true);
    return;
  }
  updateFolderSelection(files);
});
folderDrop.addEventListener('dragover', (event) => {
  event.preventDefault();
  event.dataTransfer.dropEffect = 'copy';
  folderDrop.classList.add('dragging');
});
folderDrop.addEventListener('dragleave', (event) => {
  if (!folderDrop.contains(event.relatedTarget)) {
    folderDrop.classList.remove('dragging');
  }
});
folderDrop.addEventListener('drop', async (event) => {
  event.preventDefault();
  folderDrop.classList.remove('dragging');
  const selection = ++folderSelection;
  folderInput.value = '';
  updateFolderSelection([]);
  const items = Array.from(event.dataTransfer.items).filter((item) => item.kind === 'file');
  const item = items.length === 1 ? items[0] : null;
  const directory = item?.getAsEntry?.() ?? item?.webkitGetAsEntry?.();
  if (!directory?.isDirectory) {
    setFolderStatus('请拖入一个文件夹。', true);
    return;
  }

  readingFolder = true;
  setFolderStatus('正在读取文件夹…');
  try {
    const files = [];
    await readDroppedFolder(directory, files);
    if (selection === folderSelection) {
      updateFolderSelection(files);
      if (!files.length) {
        setFolderStatus('所选文件夹为空。', true);
      }
    }
  } catch {
    if (selection === folderSelection) {
      readingFolder = false;
      setFolderStatus('无法读取文件夹，请重新选择或拖入。', true);
    }
  }
});
folderForm.addEventListener('submit', (event) => {
  if (readingFolder || !folderFiles.length) {
    event.preventDefault();
    if (!readingFolder) {
      setFolderStatus('请先选择或拖入一个文件夹。', true);
      folderDrop.focus();
    }
  }
});
folderForm.addEventListener('formdata', (event) => {
  event.formData.delete('files');
  for (const {file, path} of folderFiles) {
    event.formData.append('files', file, path);
  }
});
folderInput.required = false;
folderInput.hidden = true;
folderDrop.hidden = false;

// 首选系统剪贴板。受浏览器限制时，选中链接以便手动复制。
for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const input = button.parentElement.querySelector('input');
    let copied = false;
    try {
      await navigator.clipboard.writeText(input.value);
      copied = true;
    } catch {
      input.focus();
      input.select();
      try { copied = document.execCommand('copy'); } catch { /* 保持选中状态。 */ }
    }
    button.textContent = copied ? '已复制' : '请手动复制';
    document.getElementById('copy-status').textContent = copied ? '已复制下载链接' : '已选中链接，请使用系统复制命令';
    window.clearTimeout(button.copyReset);
    button.copyReset = window.setTimeout(() => { button.textContent = '复制链接'; }, 2000);
  });
}
