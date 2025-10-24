"""
Minimal Tkinter GUI wrapper for file_locker.py

Features:
- Pick a file, enter a password, Encrypt/Decrypt buttons
- Overwrite confirmation, success/failure toasts
- Warns user that losing the password means losing data
- Optional: copy SHA-256 checksum of the output

Run:
  py locker_gui.py
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox

import file_locker


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("AES File Locker")
        self.geometry("520x260")
        self.resizable(False, False)

        pad = 8

        self.path_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Idle")
        self.last_output: str | None = None

        # File picker
        tk.Label(self, text="File").grid(row=0, column=0, padx=pad, pady=pad, sticky="e")
        tk.Entry(self, textvariable=self.path_var, width=52).grid(
            row=0, column=1, padx=pad, pady=pad, sticky="w"
        )
        tk.Button(self, text="Browse", command=self._browse).grid(
            row=0, column=2, padx=pad, pady=pad
        )

        # Password
        tk.Label(self, text="Password").grid(row=1, column=0, padx=pad, pady=pad, sticky="e")
        tk.Entry(self, textvariable=self.pass_var, show="*", width=52).grid(
            row=1, column=1, padx=pad, pady=pad, sticky="w"
        )

        # Buttons
        btn_frame = tk.Frame(self)
        btn_frame.grid(row=2, column=0, columnspan=3, pady=(pad, pad))
        tk.Button(btn_frame, text="Encrypt", width=16, command=self._encrypt).pack(
            side=tk.LEFT, padx=6
        )
        tk.Button(btn_frame, text="Decrypt", width=16, command=self._decrypt).pack(
            side=tk.LEFT, padx=6
        )
        tk.Button(btn_frame, text="Copy Checksum", command=self._copy_checksum).pack(
            side=tk.LEFT, padx=6
        )

        # Warning + status
        warn = (
            "Lose the password = lose the file. This is local-only; "
            "no recovery, no telemetry."
        )
        tk.Label(self, text=warn, fg="red").grid(
            row=3, column=0, columnspan=3, padx=pad, pady=(0, pad)
        )
        tk.Label(self, textvariable=self.status_var).grid(
            row=4, column=0, columnspan=3, padx=pad, pady=(0, pad)
        )

    def _browse(self) -> None:
        path = filedialog.askopenfilename()
        if path:
            self.path_var.set(path)

    def _confirm_overwrite(self, out_path: str) -> bool:
        if os.path.exists(out_path):
            return messagebox.askyesno(
                "Confirm overwrite", f"Output exists:\n{out_path}\nOverwrite?"
            )
        return True

    def _encrypt(self) -> None:
        path = self.path_var.get().strip()
        pw = self.pass_var.get()
        if not path:
            messagebox.showerror("Error", "Select a file to encrypt")
            return
        if not pw:
            messagebox.showerror("Error", "Enter a password")
            return
        out_path = path + ".afle"
        if not self._confirm_overwrite(out_path):
            return
        try:
            out = file_locker.encrypt_file(
                path, out_path=out_path, password=pw, overwrite=True
            )
            self.last_output = out
            self.status_var.set(
                f"Encrypted: {os.path.basename(out)} (size {os.path.getsize(out)} bytes)"
            )
            messagebox.showinfo("Success", f"Encrypted to:\n{out}")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def _decrypt(self) -> None:
        path = self.path_var.get().strip()
        pw = self.pass_var.get()
        if not path:
            messagebox.showerror("Error", "Select a file to decrypt")
            return
        if not pw:
            messagebox.showerror("Error", "Enter a password")
            return
        if path.lower().endswith(".afle"):
            out_path = path[:-5]
        else:
            out_path = path + ".dec"
        if not self._confirm_overwrite(out_path):
            return
        try:
            out = file_locker.decrypt_file(
                path, out_path=out_path, password=pw, overwrite=True
            )
            self.last_output = out
            self.status_var.set(
                f"Decrypted: {os.path.basename(out)} (size {os.path.getsize(out)} bytes)"
            )
            messagebox.showinfo("Success", f"Decrypted to:\n{out}")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def _copy_checksum(self) -> None:
        target = self.last_output or self.path_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showerror("Error", "No output file to checksum yet")
            return
        try:
            digest = file_locker.sha256_file(target)
            self.clipboard_clear()
            self.clipboard_append(digest)
            messagebox.showinfo("Checksum copied", digest)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))


if __name__ == "__main__":
    App().mainloop()

