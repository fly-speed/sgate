for (const block of document.querySelectorAll('pre')) {
  const button = document.createElement('button');
  button.className = 'copycode';
  button.textContent = label('复制', 'Copy');
  button.onclick = async () => {
    const code = block.querySelector('code');
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = label('已复制', 'Copied');
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = document.execCommand('copy') ? label('已复制', 'Copied') : label('已选中', 'Selected');
    }
    setTimeout(() => button.textContent = label('复制', 'Copy'), 1800);
  };
  block.append(button);
}

