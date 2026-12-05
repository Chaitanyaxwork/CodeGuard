import { Fragment } from 'react';
// Lightweight lexical highlighting. Text is always escaped by React, never inserted as HTML.
function highlight(line: string) {
  return line.split(/("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\b(?:def|class|return|if|else|for|while|import|from|const|let|var|function|async|await|try|except|throw|new|public|private|void|int|true|false|None|True|False|null)\b|\b\d+(?:\.\d+)?\b|#.*$|\/\/.*$)/g).map((text, i) => {
    const kind = /^['"]/.test(text) ? 'string' : /^(#|\/\/)/.test(text) ? 'comment' : /^\d/.test(text) ? 'number' : /^(def|class|return|if|else|for|while|import|from|const|let|var|function|async|await|try|except|throw|new|public|private|void|int|true|false|None|True|False|null)$/.test(text) ? 'keyword' : '';
    return kind ? <span key={i} className={`token-${kind}`}>{text}</span> : <Fragment key={i}>{text}</Fragment>;
  });
}
export function CodeView({ text, start = 1, marked, diff = false }: { text: string; start?: number; marked?: [number, number]; diff?: boolean }) {
  return <pre className="code-view" tabIndex={0}>{text.split('\n').map((line, i) => <span key={i} className={`code-line ${diff ? (line.startsWith('+') ? 'added' : line.startsWith('-') ? 'removed' : '') : marked && start+i >= marked[0] && start+i <= marked[1] ? 'marked' : ''}`}><span className="line-no" aria-hidden="true">{diff ? '' : start + i}</span><code>{diff ? line : highlight(line)}{'\n'}</code></span>)}</pre>;
}
