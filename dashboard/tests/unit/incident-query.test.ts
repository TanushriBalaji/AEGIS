import { describe, expect, it } from "vitest";

import {
  ALLOWED_INCIDENT_SORT_FIELDS,
  DEFAULT_INCIDENT_FILTERS,
  buildIncidentQueryParams,
  type IncidentSortField,
} from "@/lib/api/incident-query";

describe("buildIncidentQueryParams", () => {
  it("uses default page_size=50, hides test incidents by default, and sets allow-listed sort", () => {
    const params = buildIncidentQueryParams(DEFAULT_INCIDENT_FILTERS);
    expect(params.get("page")).toBe("1");
    expect(params.get("page_size")).toBe("50");
    expect(params.get("sort_by")).toBe("last_seen_at");
    expect(params.get("sort_order")).toBe("desc");
    expect(params.get("include_test")).toBeNull();
  });

  it("clamps page_size to hard max 200 and min 1", () => {
    const over = buildIncidentQueryParams({
      ...DEFAULT_INCIDENT_FILTERS,
      pageSize: 9999,
    });
    expect(over.get("page_size")).toBe("200");

    const under = buildIncidentQueryParams({
      ...DEFAULT_INCIDENT_FILTERS,
      pageSize: 0,
    });
    expect(under.get("page_size")).toBe("1");
  });

  it("rejects non-allow-listed sort fields and invalid sort orders", () => {
    const params = buildIncidentQueryParams({
      ...DEFAULT_INCIDENT_FILTERS,
      sortBy: "DROP TABLE incidents; --" as unknown as IncidentSortField,
      sortOrder: "sideways" as unknown as "asc",
    });
    expect(params.get("sort_by")).toBe("last_seen_at");
    expect(params.get("sort_order")).toBe("desc");
  });

  it("accepts every allow-listed sort field", () => {
    for (const field of ALLOWED_INCIDENT_SORT_FIELDS) {
      const params = buildIncidentQueryParams({
        ...DEFAULT_INCIDENT_FILTERS,
        sortBy: field,
        sortOrder: "asc",
      });
      expect(params.get("sort_by")).toBe(field);
      expect(params.get("sort_order")).toBe("asc");
    }
  });

  it("includes normalized filters and include_test when enabled", () => {
    const params = buildIncidentQueryParams({
      ...DEFAULT_INCIDENT_FILTERS,
      status: "DETECTED",
      severity: "SEV-2",
      service: "  Demo-App ",
      search: " 5xx spike ",
      includeTest: true,
      start: "2026-12-14T00:00:00Z",
      end: "2026-12-14T01:00:00Z",
    });
    expect(params.get("status")).toBe("DETECTED");
    expect(params.get("severity")).toBe("SEV-2");
    expect(params.get("service")).toBe("demo-app");
    expect(params.get("search")).toBe("5xx spike");
    expect(params.get("include_test")).toBe("true");
    expect(params.get("start")).toBe("2026-12-14T00:00:00.000Z");
    expect(params.get("end")).toBe("2026-12-14T01:00:00.000Z");
  });
});
