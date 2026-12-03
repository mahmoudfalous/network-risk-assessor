"""Tkinter graphical user interface for the Mini Vulnerability Assessment Tool."""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

from analyzer import analyze_scan_results, assess_service
from reporter import ReportError, export_html_report, export_json_report
from scanner import ScanCancelled, ScanError, run_nmap_scan
from validator import validate_ip_address


BASE_DIR = Path(__file__).resolve().parent
ICON_PATH = BASE_DIR / "assets" / "app_icon.png"
DEFAULT_REPORTS_DIR = BASE_DIR / "reports"


class VulnerabilityAssessmentApp:
    """Main Tkinter desktop application window."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Mini Vulnerability Assessment Tool")
        self.root.geometry("980x740")
        self.root.minsize(860, 660)
        self.root.configure(bg="#F4F6F9")

        self.current_assessment: Optional[Dict[str, Any]] = None
        self.findings_by_item_id: Dict[str, Dict[str, Any]] = {}
        self.live_findings_count: int = 0
        self.is_scanning: bool = False
        self.cancel_event: threading.Event = threading.Event()
        self.app_icon_image: Optional[tk.PhotoImage] = None

        self._configure_styles()
        self._load_icon()
        self._build_layout()
        self._set_export_buttons_state(False)

    def _configure_styles(self) -> None:
        """Configure clean, modern ttk widget styling."""
        style = ttk.Style(self.root)
        available_themes = style.theme_names()
        if "clam" in available_themes:
            style.theme_use("clam")

        style.configure("Treeview", rowheight=26, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(12, 6))
        style.configure("Secondary.TButton", font=("Segoe UI", 10), padding=(10, 6))

    def _load_icon(self) -> None:
        """Load the application icon if available."""
        if not ICON_PATH.exists():
            return
        try:
            self.app_icon_image = tk.PhotoImage(file=str(ICON_PATH))
            self.root.iconphoto(True, self.app_icon_image)
        except tk.TclError:
            self.app_icon_image = None

    def _build_layout(self) -> None:
        """Build all main sections of the GUI."""
        container = tk.Frame(self.root, bg="#F4F6F9", padx=16, pady=12)
        container.pack(fill=tk.BOTH, expand=True)

        self._build_header(container)
        self._build_target_section(container)
        self._build_status_section(container)
        self._build_summary_dashboard(container)
        self._build_results_and_details(container)
        self._build_export_section(container)

    def _build_header(self, parent: tk.Frame) -> None:
        """Section 1: Application title, subtitle, and security icon."""
        header_frame = tk.Frame(parent, bg="#1F2937", padx=16, pady=12)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        if self.app_icon_image is not None:
            icon_label = tk.Label(header_frame, image=self.app_icon_image, bg="#1F2937")
            icon_label.pack(side=tk.LEFT, padx=(0, 12))

        text_frame = tk.Frame(header_frame, bg="#1F2937")
        text_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)

        title_label = tk.Label(
            text_frame,
            text="Mini Vulnerability Assessment Tool",
            font=("Segoe UI", 16, "bold"),
            fg="#FFFFFF",
            bg="#1F2937",
            anchor="w",
        )
        title_label.pack(fill=tk.X)

        subtitle_label = tk.Label(
            text_frame,
            text="Network Security Assessment  |  Defensive Rule-Based Analysis",
            font=("Segoe UI", 10),
            fg="#D1D5DB",
            bg="#1F2937",
            anchor="w",
        )
        subtitle_label.pack(fill=tk.X)

    def _build_target_section(self, parent: tk.Frame) -> None:
        """Section 2: Target IP input, Start Scan button, and Clear button."""
        target_frame = tk.LabelFrame(
            parent,
            text=" Target Configuration ",
            font=("Segoe UI", 10, "bold"),
            bg="#FFFFFF",
            fg="#111827",
            padx=12,
            pady=10,
        )
        target_frame.pack(fill=tk.X, pady=(0, 10))

        ip_label = tk.Label(
            target_frame,
            text="Target IP Address:",
            font=("Segoe UI", 10),
            bg="#FFFFFF",
            fg="#111827",
        )
        ip_label.pack(side=tk.LEFT, padx=(0, 8))

        self.ip_var = tk.StringVar(value="127.0.0.1")
        self.ip_entry = ttk.Entry(target_frame, textvariable=self.ip_var, width=28, font=("Segoe UI", 10))
        self.ip_entry.pack(side=tk.LEFT, padx=(0, 10))
        self.ip_entry.bind("<Return>", lambda _event: self.start_scan())

        self.start_button = ttk.Button(
            target_frame,
            text="Start Scan",
            style="Primary.TButton",
            command=self.start_scan,
        )
        self.start_button.pack(side=tk.LEFT, padx=(0, 8))

        self.stop_button = ttk.Button(
            target_frame,
            text="Stop Scan",
            style="Secondary.TButton",
            command=self.stop_scan,
            state=tk.DISABLED,
        )
        self.stop_button.pack(side=tk.LEFT, padx=(0, 8))

        self.clear_button = ttk.Button(
            target_frame,
            text="Clear",
            style="Secondary.TButton",
            command=self.clear_results,
        )
        self.clear_button.pack(side=tk.LEFT)

        disclaimer_label = tk.Label(
            target_frame,
            text="Authorized systems only (e.g., 127.0.0.1)",
            font=("Segoe UI", 9, "italic"),
            bg="#FFFFFF",
            fg="#6B7280",
        )
        disclaimer_label.pack(side=tk.RIGHT)

    def _build_status_section(self, parent: tk.Frame) -> None:
        """Section 3: Scan status, progress indicator, target IP, and completion message."""
        status_frame = tk.LabelFrame(
            parent,
            text=" Scan Status ",
            font=("Segoe UI", 10, "bold"),
            bg="#FFFFFF",
            fg="#111827",
            padx=12,
            pady=8,
        )
        status_frame.pack(fill=tk.X, pady=(0, 10))

        top_row = tk.Frame(status_frame, bg="#FFFFFF")
        top_row.pack(fill=tk.X, pady=(0, 6))

        self.status_var = tk.StringVar(value="Ready.")
        self.target_display_var = tk.StringVar(value="Target: None")
        self.message_var = tk.StringVar(value="Enter a target IP address and click Start Scan.")

        tk.Label(
            top_row,
            text="Status:",
            font=("Segoe UI", 10, "bold"),
            bg="#FFFFFF",
            fg="#111827",
        ).pack(side=tk.LEFT)

        self.status_label = tk.Label(
            top_row,
            textvariable=self.status_var,
            font=("Segoe UI", 10),
            bg="#FFFFFF",
            fg="#1D4ED8",
        )
        self.status_label.pack(side=tk.LEFT, padx=(6, 20))

        tk.Label(
            top_row,
            textvariable=self.target_display_var,
            font=("Segoe UI", 10),
            bg="#FFFFFF",
            fg="#374151",
        ).pack(side=tk.LEFT)

        self.progress_bar = ttk.Progressbar(status_frame, mode="indeterminate")
        self.progress_bar.pack(fill=tk.X, pady=(0, 4))

        tk.Label(
            status_frame,
            textvariable=self.message_var,
            font=("Segoe UI", 9),
            bg="#FFFFFF",
            fg="#4B5563",
            anchor="w",
        ).pack(fill=tk.X)

    def _build_summary_dashboard(self, parent: tk.Frame) -> None:
        """Section 4: Color-coded summary cards for open ports and risk levels."""
        dashboard_frame = tk.Frame(parent, bg="#F4F6F9")
        dashboard_frame.pack(fill=tk.X, pady=(0, 10))

        card_specs = [
            ("Total Open Ports", "total", "#1F2937"),
            ("Critical", "Critical", "#8B0000"),
            ("High Risk", "High", "#D32F2F"),
            ("Medium Risk", "Medium", "#EF6C00"),
            ("Low Risk", "Low", "#2E7D32"),
            ("Informational", "Informational", "#616161"),
        ]

        self.summary_vars: Dict[str, tk.StringVar] = {}
        for index, (label_text, key, color) in enumerate(card_specs):
            card = tk.Frame(dashboard_frame, bg=color, padx=10, pady=8)
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 6, 0))
            dashboard_frame.columnconfigure(index, weight=1)

            count_var = tk.StringVar(value="0")
            self.summary_vars[key] = count_var

            tk.Label(
                card,
                textvariable=count_var,
                font=("Segoe UI", 18, "bold"),
                fg="#FFFFFF",
                bg=color,
            ).pack()

            tk.Label(
                card,
                text=label_text,
                font=("Segoe UI", 9),
                fg="#FFFFFF",
                bg=color,
            ).pack()

    def _build_results_and_details(self, parent: tk.Frame) -> None:
        """Sections 5 & 6: Results Treeview table and selected finding details panel."""
        paned = tk.PanedWindow(parent, orient=tk.VERTICAL, bg="#F4F6F9", sashwidth=6)
        paned.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        # Section 5: Results Table
        table_frame = tk.LabelFrame(
            paned,
            text=" Discovered Services (Select a row for details) ",
            font=("Segoe UI", 10, "bold"),
            bg="#FFFFFF",
            fg="#111827",
            padx=8,
            pady=8,
        )

        columns = ("port", "protocol", "service", "version", "risk")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=9)

        self.tree.heading("port", text="Port")
        self.tree.heading("protocol", text="Protocol")
        self.tree.heading("service", text="Service")
        self.tree.heading("version", text="Version")
        self.tree.heading("risk", text="Risk Level")

        self.tree.column("port", width=80, anchor="center")
        self.tree.column("protocol", width=90, anchor="center")
        self.tree.column("service", width=150, anchor="w")
        self.tree.column("version", width=360, anchor="w")
        self.tree.column("risk", width=130, anchor="center")

        # Configure color-coded row tags for each risk level.
        self.tree.tag_configure("Critical", foreground="#8B0000", background="#FADBD8")
        self.tree.tag_configure("High", foreground="#C62828", background="#FFEBEE")
        self.tree.tag_configure("Medium", foreground="#E65100", background="#FFF3E0")
        self.tree.tag_configure("Low", foreground="#2E7D32", background="#E8F5E9")
        self.tree.tag_configure("Informational", foreground="#424242", background="#F5F5F5")

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", self._on_finding_selected)

        # Section 6: Finding Details
        details_frame = tk.LabelFrame(
            paned,
            text=" Finding Details ",
            font=("Segoe UI", 10, "bold"),
            bg="#FFFFFF",
            fg="#111827",
            padx=10,
            pady=8,
        )

        self.details_text = tk.Text(
            details_frame,
            height=8,
            wrap=tk.WORD,
            font=("Segoe UI", 10),
            bg="#F9FAFB",
            fg="#111827",
            relief=tk.FLAT,
            padx=8,
            pady=6,
            state=tk.DISABLED,
        )
        details_scroll = ttk.Scrollbar(details_frame, orient=tk.VERTICAL, command=self.details_text.yview)
        self.details_text.configure(yscrollcommand=details_scroll.set)

        self.details_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        details_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._set_details_text("Select a discovered service from the table above to view its risk explanation and security recommendation.")

        paned.add(table_frame, minsize=180)
        paned.add(details_frame, minsize=140)

    def _build_export_section(self, parent: tk.Frame) -> None:
        """Section 7: Report export buttons."""
        export_frame = tk.Frame(parent, bg="#F4F6F9")
        export_frame.pack(fill=tk.X)

        self.export_html_button = ttk.Button(
            export_frame,
            text="Export HTML Report",
            style="Secondary.TButton",
            command=self.export_html,
        )
        self.export_html_button.pack(side=tk.LEFT, padx=(0, 10))

        self.export_json_button = ttk.Button(
            export_frame,
            text="Export JSON Report",
            style="Secondary.TButton",
            command=self.export_json,
        )
        self.export_json_button.pack(side=tk.LEFT)

    def _set_details_text(self, content: str) -> None:
        """Safely update the read-only Finding Details text widget."""
        self.details_text.configure(state=tk.NORMAL)
        self.details_text.delete("1.0", tk.END)
        self.details_text.insert("1.0", content)
        self.details_text.configure(state=tk.DISABLED)

    def _set_export_buttons_state(self, enabled: bool) -> None:
        state = tk.NORMAL if enabled else tk.DISABLED
        self.export_html_button.configure(state=state)
        self.export_json_button.configure(state=state)

    def _set_status(self, status_text: str, message_text: Optional[str] = None, color: str = "#1D4ED8") -> None:
        self.status_var.set(status_text)
        self.status_label.configure(fg=color)
        if message_text is not None:
            self.message_var.set(message_text)

    def _reset_summary_and_table(self) -> None:
        for var in self.summary_vars.values():
            var.set("0")
        for item_id in self.tree.get_children():
            self.tree.delete(item_id)
        self.findings_by_item_id.clear()
        self.live_findings_count = 0
        self.current_assessment = None
        self._set_export_buttons_state(False)
        self._set_details_text(
            "Select a discovered service from the table above to view its risk explanation and security recommendation."
        )

    def clear_results(self) -> None:
        """Reset inputs, status, summary cards, table, and finding details."""
        if self.is_scanning:
            messagebox.showinfo("Scan in Progress", "Please wait for the active scan to finish before clearing.")
            return

        self.ip_var.set("")
        self.target_display_var.set("Target: None")
        self._set_status("Ready.", "Enter a target IP address and click Start Scan.", "#1D4ED8")
        self._reset_summary_and_table()

    def start_scan(self) -> None:
        """Validate the target IP and launch a background Nmap scan thread."""
        if self.is_scanning:
            return

        self._set_status("Validating target.", "Checking the provided IP address...", "#1D4ED8")
        raw_ip = self.ip_var.get()
        is_valid, result_message = validate_ip_address(raw_ip)

        if not is_valid:
            self._set_status("Failed.", result_message, "#C62828")
            messagebox.showerror("Invalid IP Address", result_message)
            return

        target_ip = result_message
        self.is_scanning = True
        self.cancel_event.clear()
        self._reset_summary_and_table()
        self.target_display_var.set(f"Target: {target_ip}")
        self._set_status("Scanning...", f"Running defensive Nmap service scan on {target_ip}...", "#1D4ED8")
        self.start_button.configure(state=tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL)
        self.clear_button.configure(state=tk.DISABLED)
        self.ip_entry.configure(state=tk.DISABLED)
        self.progress_bar.start(12)

        worker = threading.Thread(
            target=self._run_scan_worker,
            args=(target_ip,),
            daemon=True,
        )
        worker.start()

    def stop_scan(self) -> None:
        """Signal the background Nmap scan to stop immediately."""
        if not self.is_scanning:
            return
        self.cancel_event.set()
        self.stop_button.configure(state=tk.DISABLED)
        self._set_status("Stopping...", "Stopping active Nmap scan...", "#E65100")

    def _on_live_port_discovered(self, discovered: Dict[str, Any]) -> None:
        """Display each newly discovered open port in the GUI while Nmap is still scanning."""
        if not self.is_scanning or self.cancel_event.is_set():
            return

        preliminary = assess_service(
            {
                "port": discovered["port"],
                "protocol": discovered["protocol"],
                "service": "unknown",
                "version": "Detecting version...",
            }
        )
        risk = preliminary["risk_level"]
        item_id = self.tree.insert(
            "",
            tk.END,
            values=(
                preliminary["port"],
                preliminary["protocol"],
                preliminary["service"],
                preliminary["version"],
                risk,
            ),
            tags=(risk,),
        )
        self.findings_by_item_id[item_id] = preliminary
        self.live_findings_count += 1

        # Update summary counters live as ports are discovered.
        self.summary_vars["total"].set(str(self.live_findings_count))
        if risk in self.summary_vars:
            current_count = int(self.summary_vars[risk].get())
            self.summary_vars[risk].set(str(current_count + 1))

        self.message_var.set(
            f"Discovered open port {preliminary['port']}/{preliminary['protocol']} "
            f"({self.live_findings_count} found so far — probing service versions...)"
        )

    def _run_scan_worker(self, target_ip: str) -> None:
        """Execute Nmap and risk analysis on a background thread."""
        try:
            scan_data = run_nmap_scan(
                target_ip,
                on_port_discovered=lambda port_info: self.root.after(
                    0, lambda info=port_info: self._on_live_port_discovered(info)
                ),
                cancel_event=self.cancel_event,
            )
            self.root.after(
                0,
                lambda: self._set_status(
                    "Analyzing results...",
                    "Evaluating discovered services against security rules...",
                    "#1D4ED8",
                ),
            )
            assessment = analyze_scan_results(scan_data)
            self.root.after(0, lambda: self._on_scan_success(assessment))
        except ScanCancelled:
            self.root.after(0, self._on_scan_cancelled)
        except ScanError as exc:
            error_msg = str(exc)
            self.root.after(0, lambda: self._on_scan_failure(error_msg))
        except Exception as exc:  # Defensive catch-all so GUI never crashes unexpectedly.
            error_msg = f"An unexpected error occurred during scanning: {exc}"
            self.root.after(0, lambda: self._on_scan_failure(error_msg))

    def _finish_scan_ui_state(self) -> None:
        """Restore interactive controls after a scan ends."""
        self.is_scanning = False
        self.progress_bar.stop()
        self.start_button.configure(state=tk.NORMAL)
        self.stop_button.configure(state=tk.DISABLED)
        self.clear_button.configure(state=tk.NORMAL)
        self.ip_entry.configure(state=tk.NORMAL)

    def _on_scan_cancelled(self) -> None:
        """Handle user-initiated scan cancellation cleanly on the main GUI thread."""
        self._finish_scan_ui_state()
        self._set_status(
            "Stopped.",
            f"Scan stopped by user. ({self.live_findings_count} open port(s) discovered before stopping.)",
            "#E65100",
        )

    def _on_scan_success(self, assessment: Dict[str, Any]) -> None:
        """Populate dashboard cards and results table on the main GUI thread."""
        self._finish_scan_ui_state()
        self.current_assessment = assessment

        # Replace preliminary live rows with the complete analyzed findings.
        for item_id in self.tree.get_children():
            self.tree.delete(item_id)
        self.findings_by_item_id.clear()

        summary = assessment.get("risk_summary", {})
        self.summary_vars["total"].set(str(assessment.get("total_open_ports", 0)))
        for level in ("Critical", "High", "Medium", "Low", "Informational"):
            self.summary_vars[level].set(str(summary.get(level, 0)))

        findings: List[Dict[str, Any]] = assessment.get("findings", [])
        for finding in findings:
            risk = finding.get("risk_level", "Informational")
            item_id = self.tree.insert(
                "",
                tk.END,
                values=(
                    finding.get("port", ""),
                    finding.get("protocol", "tcp"),
                    finding.get("service", "Unknown"),
                    finding.get("version", "Unknown"),
                    risk,
                ),
                tags=(risk,),
            )
            self.findings_by_item_id[item_id] = finding

        self._set_export_buttons_state(True)

        total_ports = assessment.get("total_open_ports", 0)
        target = assessment.get("target", "")
        if total_ports == 0:
            self._set_status(
                "Completed.",
                f"Scan completed for {target}. No open ports were detected.",
                "#2E7D32",
            )
            self._set_details_text(
                f"No open ports were detected on {target}.\n\n"
                "You can still export an HTML or JSON report documenting this scan."
            )
            messagebox.showinfo(
                "Scan Completed",
                f"Scan completed for {target}.\nNo open ports were detected.",
            )
        else:
            self._set_status(
                "Completed.",
                f"Scan completed for {target}. Found {total_ports} open port(s). Select a row to inspect details.",
                "#2E7D32",
            )
            # Automatically select the first finding so the user immediately sees details.
            first_item = self.tree.get_children()[0]
            self.tree.selection_set(first_item)
            self.tree.focus(first_item)
            self._display_finding_details(self.findings_by_item_id[first_item])

    def _on_scan_failure(self, error_message: str) -> None:
        """Handle scan failure gracefully on the main GUI thread."""
        self._finish_scan_ui_state()
        self._set_status("Failed.", error_message, "#C62828")
        messagebox.showerror("Scan Failed", error_message)

    def _on_finding_selected(self, _event: Any) -> None:
        """Display details when the user clicks a row in the Results Table."""
        selected = self.tree.selection()
        if not selected:
            return
        finding = self.findings_by_item_id.get(selected[0])
        if finding:
            self._display_finding_details(finding)

    def _display_finding_details(self, finding: Dict[str, Any]) -> None:
        """Format and display full information for the selected finding."""
        details = (
            f"Port: {finding.get('port', '')}/{finding.get('protocol', 'tcp')}\n"
            f"Service: {finding.get('service', 'Unknown')}\n"
            f"Version: {finding.get('version', 'Unknown')}\n"
            f"Risk Level: {str(finding.get('risk_level', 'Informational')).upper()}\n\n"
            f"Reason:\n{finding.get('reason', 'No reason provided.')}\n\n"
            f"Recommendation:\n{finding.get('recommendation', 'No recommendation provided.')}"
        )
        self._set_details_text(details)

    def _default_report_filename(self, extension: str) -> str:
        target = "scan"
        if self.current_assessment:
            target = str(self.current_assessment.get("target", "scan")).replace(":", "_").replace(".", "_")
        return f"assessment_{target}.{extension}"

    def export_html(self) -> None:
        """Export the current assessment as an HTML report."""
        if not self.current_assessment:
            messagebox.showwarning("No Results", "Run a scan before exporting a report.")
            return

        DEFAULT_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        file_path = filedialog.asksaveasfilename(
            title="Save HTML Security Report",
            initialdir=str(DEFAULT_REPORTS_DIR),
            initialfile=self._default_report_filename("html"),
            defaultextension=".html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")],
        )
        if not file_path:
            return

        self._set_status("Generating report...", "Saving HTML report...", "#1D4ED8")
        self.root.update_idletasks()
        try:
            saved_path = export_html_report(self.current_assessment, file_path)
        except ReportError as exc:
            self._set_status("Completed.", f"Report export failed: {exc}", "#C62828")
            messagebox.showerror("Export Failed", str(exc))
            return

        self._set_status("Completed.", f"HTML report saved to {saved_path.name}.", "#2E7D32")
        messagebox.showinfo("Export Successful", f"HTML report successfully saved to:\n{saved_path}")

    def export_json(self) -> None:
        """Export the current assessment as a JSON report."""
        if not self.current_assessment:
            messagebox.showwarning("No Results", "Run a scan before exporting a report.")
            return

        DEFAULT_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        file_path = filedialog.asksaveasfilename(
            title="Save JSON Security Report",
            initialdir=str(DEFAULT_REPORTS_DIR),
            initialfile=self._default_report_filename("json"),
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not file_path:
            return

        self._set_status("Generating report...", "Saving JSON report...", "#1D4ED8")
        self.root.update_idletasks()
        try:
            saved_path = export_json_report(self.current_assessment, file_path)
        except ReportError as exc:
            self._set_status("Completed.", f"Report export failed: {exc}", "#C62828")
            messagebox.showerror("Export Failed", str(exc))
            return

        self._set_status("Completed.", f"JSON report saved to {saved_path.name}.", "#2E7D32")
        messagebox.showinfo("Export Successful", f"JSON report successfully saved to:\n{saved_path}")


def launch_gui() -> None:
    """Create the root Tkinter window and start the application loop."""
    root = tk.Tk()
    VulnerabilityAssessmentApp(root)
    root.mainloop()

