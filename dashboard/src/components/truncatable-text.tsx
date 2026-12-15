"use client";

import { useState } from "react";

export function TruncatableText({
  text,
  maxChars = 240,
  mono = false,
}: {
  text: string;
  maxChars?: number;
  mono?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);

  if (text.length <= maxChars) {
    return (
      <span className={mono ? "font-mono text-xs break-all" : "break-words"}>
        {text}
      </span>
    );
  }

  return (
    <span className={mono ? "font-mono text-xs break-all" : "break-words"}>
      {expanded ? text : `${text.slice(0, maxChars)}…`}{" "}
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="ml-1 font-sans text-xs font-medium text-sky-600 hover:underline focus:outline-none focus:ring-2 focus:ring-sky-500 dark:text-sky-400"
      >
        {expanded ? "Show less" : "Expand"}
      </button>
    </span>
  );
}
