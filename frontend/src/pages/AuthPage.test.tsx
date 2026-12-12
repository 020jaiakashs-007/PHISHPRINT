import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthPage } from "./AuthPage";

afterEach(cleanup);

function renderRegistration() {
  const onRegister = vi.fn().mockResolvedValue(undefined);
  render(
    <AuthPage
      mode="register"
      navigate={vi.fn()}
      onLogin={vi.fn().mockResolvedValue(undefined)}
      onRegister={onRegister}
    />,
  );
  return onRegister;
}

describe("registration validation", () => {
  it("blocks usernames outside backend limits and associates the inline error", () => {
    const onRegister = renderRegistration();
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "a".repeat(33) },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "a secure password" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "a secure password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    const username = screen.getByRole("textbox", { name: "Username" });
    const error = screen.getByText(
      "Usernames must contain no more than 32 characters.",
    );
    expect(onRegister).not.toHaveBeenCalled();
    expect(username).toHaveAttribute("aria-invalid", "true");
    expect(error).toHaveAttribute("role", "alert");
    expect(username.getAttribute("aria-describedby")?.split(" ")).toContain(
      error.id,
    );
  });

  it("blocks registration passwords below the backend minimum", () => {
    const onRegister = renderRegistration();
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "analyst01" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "short-pass" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "short-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    expect(onRegister).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Password")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    expect(
      screen.getByText("Passwords must contain at least 12 characters."),
    ).toBeInTheDocument();
  });
});
