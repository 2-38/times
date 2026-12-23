import { describe, expect, it } from "vitest";
import { DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT } from "../../packages/protocol/src/limits.ts";
import { ApiError } from "../../apps/worker/src/errors.ts";
import { parseListQuery } from "../../apps/worker/src/util.ts";

describe("parseListQuery", () => {
  it("defaults when absent (empty before = absent) and clamps oversized limits", () => {
    expect(parseListQuery(undefined, undefined)).toEqual({ limit: DEFAULT_LIST_LIMIT, before: null });
    expect(parseListQuery(undefined, "")).toEqual({ limit: DEFAULT_LIST_LIMIT, before: null });
    expect(parseListQuery("1", "0")).toEqual({ limit: 1, before: 0 });
    expect(parseListQuery("100000", undefined).limit).toBe(MAX_LIST_LIMIT);
    expect(parseListQuery("25", "1790000000000")).toEqual({ limit: 25, before: 1790000000000 });
  });

  it("throws a 400 ApiError for malformed values", () => {
    for (const [limit, before] of [
      ["", undefined],
      ["0", undefined],
      ["-1", undefined],
      ["abc", undefined],
      ["1.5", undefined],
      [" 5", undefined],
      ["99999999999999999999", undefined],
      [undefined, "abc"],
      [undefined, "-1"],
      [undefined, "1.5"],
      [undefined, "0x10"],
      [undefined, "9007199254740993"],
    ] as const) {
      let err: unknown;
      try {
        parseListQuery(limit, before);
      } catch (e) {
        err = e;
      }
      expect(err, `${limit}/${before}`).toBeInstanceOf(ApiError);
      expect((err as ApiError).status).toBe(400);
    }
  });
});
