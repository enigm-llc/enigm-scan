// @vitest-environment jsdom
import React from "react";
import { afterEach, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { Toaster } from "./Toaster";
import { clearToasts, dismissErrors, toast } from "./toast";

afterEach(() => {
  cleanup();
  clearToasts();
  vi.useRealTimers();
});

it("shows each message once, at most three, and lets them go on their own", () => {
  vi.useFakeTimers();
  render(<Toaster />);
  act(() => {
    toast.error("The phone was disconnected.");
    toast.error("The phone was disconnected.");
    toast.info("One");
    toast.info("Two");
    toast.success("Report saved");
  });
  // The repeated message appears once; the oldest gives way to the newest.
  expect(screen.queryByText("The phone was disconnected.")).toBeNull();
  expect(screen.getAllByRole("status")).toHaveLength(3);
  act(() => {
    vi.advanceTimersByTime(10_000);
  });
  expect(screen.queryByText("Report saved")).toBeNull();
});

it("lets a passing error go on its own or when clicked", () => {
  vi.useFakeTimers();
  render(<Toaster />);
  act(() => toast.error("No phone was found."));
  expect(screen.getByRole("alert").className).toContain("is-error");
  act(() => {
    vi.advanceTimersByTime(10_000);
  });
  expect(screen.queryByRole("alert")).toBeNull();
  act(() => toast.error("No phone was found."));
  fireEvent.click(screen.getByRole("alert"));
  expect(screen.queryByRole("alert")).toBeNull();
});

it("keeps an error the screen depends on until the person acts, with no cross", () => {
  vi.useFakeTimers();
  render(<Toaster />);
  act(() => {
    toast.error("The phone could not be copied.", { stays: true });
    toast.info("Report saved");
  });
  const alert = screen.getByRole("alert");
  expect(alert.querySelector("button")).toBeNull();
  expect(screen.queryByRole("button", { name: /close/i })).toBeNull();
  fireEvent.click(alert);
  act(() => {
    vi.advanceTimersByTime(60_000);
  });
  expect(screen.getByRole("alert")).toBeTruthy();
  // Searching, starting or retrying again clears it.
  act(() => dismissErrors());
  expect(screen.queryByRole("alert")).toBeNull();
});
