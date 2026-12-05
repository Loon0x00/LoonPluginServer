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
const folderStatus = document.getElementById('folder-status');
folderInput.addEventListener('change', () => {
  folderStatus.textContent = folderInput.files.length ? `已选择 ${folderInput.files.length} 个文件。` : '';
});
folderForm.addEventListener('formdata', (event) => {
  event.formData.delete('files');
  for (const file of folderInput.files) {
    event.formData.append('files', file, file.webkitRelativePath || file.name);
  }
});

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
