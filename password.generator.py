"""
password_generator.py
A polished password generator GUI using Tkinter (no external dependencies).

Features:
- Choose length (8–64)
- Toggle inclusion: lowercase, uppercase, digits, symbols
- Entropy-based strength meter (bits)
- Copy to clipboard
- Save generated passwords to a file
- History of last generated passwords in the UI
- Uses secrets for secure randomness
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import string
import secrets
import math
from datetime import datetime

# ---------------------------
# Utility: secure password generator and entropy calculator
# ---------------------------
CHARSETS = {
    "lowercase": string.ascii_lowercase,
    "uppercase": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!@#$%^&*()-_=+[]{};:,.<>?/\\|`~"
}

def build_charset(include_lower, include_upper, include_digits, include_symbols):
    s = ""
    if include_lower:
        s += CHARSETS["lowercase"]
    if include_upper:
        s += CHARSETS["uppercase"]
    if include_digits:
        s += CHARSETS["digits"]
    if include_symbols:
        s += CHARSETS["symbols"]
    return s

def generate_password(length, charset):
    if not charset:
        raise ValueError("Character set is empty.")
    # Use secrets.choice for cryptographically secure selection
    return ''.join(secrets.choice(charset) for _ in range(length))

def estimate_entropy_bits(length, charset_length):
    # Entropy ≈ length * log2(|charset|)
    if charset_length <= 1:
        return 0.0
    return length * math.log2(charset_length)

def strength_label_for_entropy(bits):
    # Rough scale
    if bits < 28:
        return "Very Weak"
    if bits < 36:
        return "Weak"
    if bits < 60:
        return "Moderate"
    if bits < 80:
        return "Strong"
    return "Very Strong"

# ---------------------------
# GUI
# ---------------------------
class PasswordGeneratorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Polished Password Generator ✨")
        self.root.geometry("640x420")
        self.root.resizable(False, False)

        # Styling
        self.style = ttk.Style(root)
        try:
            self.style.theme_use("clam")
        except:
            pass
        self.style.configure("TLabel", font=("Segoe UI", 10))
        self.style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"))
        self.style.configure("TButton", font=("Segoe UI", 10))
        self.style.configure("TCheckbutton", font=("Segoe UI", 10))

        # Main frame
        self.main = ttk.Frame(root, padding=14)
        self.main.pack(fill="both", expand=True)

        # Header
        ttk.Label(self.main, text="Password Generator", style="Header.TLabel").grid(row=0, column=0, columnspan=3, sticky="w")

        # Password display
        self.password_var = tk.StringVar()
        entry_frame = ttk.Frame(self.main)
        entry_frame.grid(row=1, column=0, columnspan=3, pady=(8, 12), sticky="we")
        entry_frame.columnconfigure(0, weight=1)
        self.pw_entry = ttk.Entry(entry_frame, textvariable=self.password_var, font=("Consolas", 12), justify="center")
        self.pw_entry.grid(row=0, column=0, sticky="we", padx=(0,6))
        ttk.Button(entry_frame, text="Copy", command=self.copy_to_clipboard).grid(row=0, column=1, sticky="e")

        # Options frame
        options = ttk.LabelFrame(self.main, text="Options", padding=10)
        options.grid(row=2, column=0, sticky="nsew", padx=(0,8))

        # Length slider
        ttk.Label(options, text="Length:").grid(row=0, column=0, sticky="w")
        self.length_var = tk.IntVar(value=16)
        self.length_scale = ttk.Scale(options, from_=8, to=64, orient="horizontal", variable=self.length_var, command=self.update_length_label)
        self.length_scale.grid(row=0, column=1, sticky="we", padx=(8,8))
        options.columnconfigure(1, weight=1)
        self.length_label = ttk.Label(options, text="16")
        self.length_label.grid(row=0, column=2, sticky="e")

        # Checkboxes for character types
        self.lower_var = tk.BooleanVar(value=True)
        self.upper_var = tk.BooleanVar(value=True)
        self.digit_var = tk.BooleanVar(value=True)
        self.symbol_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options, text="Lowercase (a-z)", variable=self.lower_var).grid(row=1, column=0, sticky="w", pady=(6,0))
        ttk.Checkbutton(options, text="Uppercase (A-Z)", variable=self.upper_var).grid(row=1, column=1, sticky="w")
        ttk.Checkbutton(options, text="Digits (0-9)", variable=self.digit_var).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(options, text="Symbols (!@#...)", variable=self.symbol_var).grid(row=2, column=1, sticky="w")

        # Buttons
        btn_frame = ttk.Frame(self.main)
        btn_frame.grid(row=2, column=1, columnspan=2, sticky="nsew")
        ttk.Button(btn_frame, text="Generate", command=self.generate_and_display, width=12).grid(row=0, column=0, padx=(6,6), pady=(6,6))
        ttk.Button(btn_frame, text="Save...", command=self.save_history, width=12).grid(row=0, column=1, padx=(6,6))
        ttk.Button(btn_frame, text="Clear History", command=self.clear_history, width=12).grid(row=0, column=2, padx=(6,6))

        # Strength & entropy
        strength_frame = ttk.Frame(self.main, padding=(0,12,0,8))
        strength_frame.grid(row=3, column=0, columnspan=3, sticky="we")
        self.entropy_var = tk.StringVar(value="Entropy: 0 bits")
        ttk.Label(strength_frame, textvariable=self.entropy_var).pack(side="left", padx=(0,10))
        self.strength_bar = ttk.Progressbar(strength_frame, length=240, maximum=100)
        self.strength_bar.pack(side="left", padx=(0,10))
        self.strength_label_var = tk.StringVar(value="Very Weak")
        ttk.Label(strength_frame, textvariable=self.strength_label_var, font=("Segoe UI", 10, "bold")).pack(side="left")

        # History
        history_frame = ttk.LabelFrame(self.main, text="History (last 12)", padding=8)
        history_frame.grid(row=4, column=0, columnspan=3, sticky="nsew")
        history_frame.columnconfigure(0, weight=1)
        self.history_listvar = tk.Variable(value=[])
        self.history_listbox = tk.Listbox(history_frame, listvariable=self.history_listvar, height=6, font=("Consolas", 10))
        self.history_listbox.grid(row=0, column=0, sticky="nsew")
        self.history_listbox.bind("<Double-Button-1>", self.use_selected_history)
        scroll = ttk.Scrollbar(history_frame, orient="vertical", command=self.history_listbox.yview)
        self.history_listbox.configure(yscrollcommand=scroll.set)
        scroll.grid(row=0, column=1, sticky="ns")

        # Store history internally
        self.history = []

        # Footer
        footer = ttk.Label(self.main, text="Double-click a history entry to copy it to the input.", font=("Segoe UI", 9))
        footer.grid(row=5, column=0, columnspan=3, sticky="w", pady=(8,0))

        # Initial generation
        self.generate_and_display()

    def update_length_label(self, *_):
        val = int(self.length_var.get())
        self.length_label.config(text=str(val))

    def generate_and_display(self):
        length = int(self.length_var.get())
        include_lower = self.lower_var.get()
        include_upper = self.upper_var.get()
        include_digits = self.digit_var.get()
        include_symbols = self.symbol_var.get()

        charset = build_charset(include_lower, include_upper, include_digits, include_symbols)
        if not charset:
            messagebox.showwarning("No characters selected", "Please select at least one character type.")
            return

        pw = generate_password(length, charset)
        self.password_var.set(pw)
        # Update entropy and strength
        bits = estimate_entropy_bits(length, len(set(charset)))
        self.entropy_var.set(f"Entropy: {bits:.1f} bits")
        label = strength_label_for_entropy(bits)
        self.strength_label_var.set(label)
        # Map bits to progress bar (0–100). Cap at 100
        pct = min(100, int(round((bits / 100) * 100)))
        self.strength_bar['value'] = pct

        # Add to history with timestamp
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        item = f"{timestamp}  •  {pw}"
        self.history.insert(0, item)
        if len(self.history) > 12:
            self.history = self.history[:12]
        self._refresh_history_listbox()

    def _refresh_history_listbox(self):
        self.history_listvar.set(self.history)

    def copy_to_clipboard(self):
        pw = self.password_var.get()
        if not pw:
            messagebox.showinfo("Nothing to copy", "Generate a password first.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(pw)
        messagebox.showinfo("Copied", "Password copied to clipboard.")

    def use_selected_history(self, event=None):
        sel = self.history_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        item = self.history[idx]
        # item format: "timestamp  •  password"
        try:
            pw = item.split("  •  ", 1)[1]
        except Exception:
            pw = item
        self.password_var.set(pw)
        self.copy_to_clipboard()

    def save_history(self):
        if not self.history:
            messagebox.showinfo("No history", "Nothing to save. Generate some passwords first.")
            return
        file_path = filedialog.asksaveasfilename(title="Save passwords", defaultextension=".txt",
                                                 filetypes=[("Text files","*.txt"),("All files","*.*")])
        if not file_path:
            return
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write("Saved passwords from Password Generator\n")
                f.write(f"Created: {datetime.now().isoformat(sep=' ', timespec='seconds')}\n\n")
                for line in self.history:
                    f.write(line + "\n")
            messagebox.showinfo("Saved", f"History saved to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Error saving", f"Failed to save file:\n{e}")

    def clear_history(self):
        if not self.history:
            return
        if messagebox.askyesno("Clear history", "Clear all saved history from the UI? This does not delete saved files."):
            self.history.clear()
            self._refresh_history_listbox()

# ---------------------------
# Run
# ---------------------------
def main():
    root = tk.Tk()
    app = PasswordGeneratorApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
