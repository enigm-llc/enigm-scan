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
  render(<Toaster closeLabel="Close" />);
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

it("keeps an error on screen until its cross is clicked", () => {
  vi.useFakeTimers();
  render(<Toaster closeLabel="Close" />);
  act(() => toast.error("Something went wrong."));
  const alert = screen.getByRole("alert");
  expect(alert.className).toContain("is-error");
  // Clicking the message itself, or waiting, does not take it away.
  fireEvent.click(alert);
  act(() => {
    vi.advanceTimersByTime(60_000);
  });
  expect(screen.getByRole("alert")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("alert")).toBeNull();
});

it("clears the errors when the person acts again, and only them", () => {
  render(<Toaster closeLabel="Close" />);
  act(() => {
    toast.error("The phone was disconnected.");
    toast.info("Report saved");
  });
  act(() => dismissErrors());
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("Report saved")).toBeTruthy();
});
