function splitLines(text) {
  return String(text).split('\n');
}
function lineDiff(oldText, newText, filePath = '') {
  const oldLines = splitLines(oldText);
  const newLines = splitLines(newText);
  const matrixSize = oldLines.length * newLines.length;
  let operations;
  if (matrixSize <= 1000000) {
    const table = Array.from({ length: oldLines.length + 1 }, () => new Uint32Array(newLines.length + 1));
    for (let i = oldLines.length - 1; i >= 0; i--) {
      for (let j = newLines.length - 1; j >= 0; j--) {
        table[i][j] = oldLines[i] === newLines[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
      }
    }
    operations = [];
    let i = 0;
    let j = 0;
    while (i < oldLines.length || j < newLines.length) {
      if (i < oldLines.length && j < newLines.length && oldLines[i] === newLines[j]) {
        operations.push([' ', oldLines[i]]);
        i++;
        j++;
      } else if (j < newLines.length && (i === oldLines.length || table[i][j + 1] >= table[i + 1][j])) {
        operations.push(['+', newLines[j]]);
        j++;
      } else {
        operations.push(['-', oldLines[i]]);
        i++;
      }
    }
  } else {
    let prefix = 0;
    while (prefix < oldLines.length && prefix < newLines.length && oldLines[prefix] === newLines[prefix]) prefix++;
    let suffix = 0;
    while (suffix < oldLines.length - prefix && suffix < newLines.length - prefix && oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]) suffix++;
    operations = [];
    for (let i = 0; i < prefix; i++) operations.push([' ', oldLines[i]]);
    for (let i = prefix; i < oldLines.length - suffix; i++) operations.push(['-', oldLines[i]]);
    for (let i = prefix; i < newLines.length - suffix; i++) operations.push(['+', newLines[i]]);
    for (let i = oldLines.length - suffix; i < oldLines.length; i++) operations.push([' ', oldLines[i]]);
  }
  const header = '--- a/' + filePath + '\n+++ b/' + filePath + '\n@@ -1,' + oldLines.length + ' +1,' + newLines.length + ' @@\n';
  const body = operations.map(([kind, line]) => kind + line).join('\n');
  const full = header + body;
  return {
    text: full.slice(0, 1024 * 1024),
    truncated: Buffer.byteLength(full) > 1024 * 1024,
    additions: operations.filter(item => item[0] === '+').length,
    deletions: operations.filter(item => item[0] === '-').length
  };
}
module.exports = { lineDiff };