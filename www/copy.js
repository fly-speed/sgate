for (const block of document.querySelectorAll('pre')) {
  const button = document.createElement('button');
  button.className = 'copycode';
  button.textContent = '复制';
  button.onclick = async () => {
    const code = block.querySelector('code');
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = '已复制';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = document.execCommand('copy') ? '已复制' : '已选中';
    }
    setTimeout(() => button.textContent = '复制', 1800);
  };
  block.append(button);
}

