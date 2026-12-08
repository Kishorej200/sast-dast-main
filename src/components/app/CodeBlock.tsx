import { cn } from "@/lib/utils";

const KW = /\b(public|private|protected|static|final|class|new|return|import|void|throws|try|catch|if|else|for|while|String|int|long|byte|boolean|extends|implements|package|null|true|false)\b/g;
function hl(line: string) {
  const parts: React.ReactNode[] = []; let last = 0;
  const re = /("(?:[^"\\]|\\.)*")|(\/\/.*$)|\b(public|private|protected|static|final|class|new|return|import|void|throws|try|catch|if|else|for|while|extends|implements|package|null|true|false)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m.index > last) parts.push(line.slice(last, m.index));
    parts.push(<span key={m.index} className={m[1] ? "text-sev-medium" : m[2] ? "text-muted-foreground italic" : "text-primary"}>{m[0]}</span>);
    last = m.index + m[0].length;
  }
  parts.push(line.slice(last));
  return parts;
}
void KW;
export function CodeBlock({ code, startLine = 1, highlight, className }: { code: string; startLine?: number; highlight?: number; className?: string }) {
  return (
    <pre className={cn("overflow-x-auto rounded-lg border bg-background/70 p-3 font-mono text-xs leading-relaxed", className)}>
      {code.split("\n").map((l, i) => (
        <div key={i} className={cn("flex", startLine + i === highlight && "-mx-3 bg-sev-critical/15 px-3")}>
          <span className="mr-4 w-8 shrink-0 select-none text-right text-muted-foreground/60">{startLine + i}</span>
          <span className="whitespace-pre">{hl(l)}</span>
        </div>
      ))}
    </pre>
  );
}
