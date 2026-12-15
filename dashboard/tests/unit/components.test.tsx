import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  CorrelationConfidenceBadge,
  SeverityBadge,
} from "@/components/severity-badge";
import { TruncatableText } from "@/components/truncatable-text";
import type { IncidentSeverity } from "@/lib/api/types";

describe("SeverityBadge", () => {
  const cases: Array<[IncidentSeverity, string]> = [
    ["SEV-1", "SEV-1 Critical"],
    ["SEV-2", "SEV-2 High"],
    ["SEV-3", "SEV-3 Medium"],
    ["SEV-4", "SEV-4 Low"],
    ["INFORMATIONAL", "INFO"],
  ];

  it.each(cases)(
    "renders visible text label alongside color styling for %s",
    (severity, expectedLabel) => {
      render(<SeverityBadge severity={severity} />);
      const badge = screen.getByText(expectedLabel);
      expect(badge).toBeInTheDocument();
      expect(badge.className).toMatch(/border-/);
    }
  );

  it("renders compact severity code when compact=true", () => {
    render(<SeverityBadge severity="SEV-2" compact />);
    expect(screen.getByText("SEV-2")).toBeInTheDocument();
  });
});

describe("CorrelationConfidenceBadge", () => {
  it("uses non-causal wording and never says caused by", () => {
    const { container } = render(
      <div>
        <CorrelationConfidenceBadge confidence="DIRECT" />
        <CorrelationConfidenceBadge confidence="STRONG" />
        <CorrelationConfidenceBadge confidence="WEAK" />
      </div>
    );
    const text = container.textContent ?? "";
    expect(text).toContain("DIRECT");
    expect(text).toContain("STRONG");
    expect(text).toContain("WEAK");
    expect(text).toContain("Related");
    expect(text).toContain("Possibly related");
    expect(text.toLowerCase()).not.toContain("caused by");
  });
});

describe("TruncatableText", () => {
  it("renders short text without an expand toggle", () => {
    render(<TruncatableText text="Short message" maxChars={50} />);
    expect(screen.getByText("Short message")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("truncates long text and toggles expand/collapse", () => {
    const longText = "A".repeat(120);
    render(<TruncatableText text={longText} maxChars={40} />);

    expect(screen.getByText(`${"A".repeat(40)}…`)).toBeInTheDocument();
    const expandBtn = screen.getByRole("button", { name: "Expand" });
    fireEvent.click(expandBtn);

    expect(screen.getByText(longText)).toBeInTheDocument();
    const collapseBtn = screen.getByRole("button", { name: "Show less" });
    fireEvent.click(collapseBtn);
    expect(screen.getByText(`${"A".repeat(40)}…`)).toBeInTheDocument();
  });
});
