# -*- coding: utf-8 -*-
"""
gui.py —— 端口扫描器的图形界面（tkinter）

"""

import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

import scanner


class ScannerApp:
    def __init__(self, root):
        self.root = root
        root.title("端口扫描器") 
        root.geometry("760x620")
        root.resizable(True, True)

        self.msg_queue = queue.Queue()
        self.scan_thread = None  
        self.total_ports = 0     

        self._build_widgets()
 
    def _build_widgets(self):
        pad = {"padx": 8, "pady": 4}
 
        frm_target = ttk.LabelFrame(self.root, text="扫描目标")
        frm_target.pack(fill="x", **pad)

        ttk.Label(frm_target, text="目标 IP / 域名:").grid(
            row=0, column=0, sticky="w", padx=6, pady=6)
        self.target_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(frm_target, textvariable=self.target_var, width=40).grid(
            row=0, column=1, sticky="w", padx=6, pady=6)

        ttk.Label(frm_target, text="端口范围:").grid(
            row=1, column=0, sticky="w", padx=6, pady=6)
        self.port_var = tk.StringVar(value="1-1000")
        ttk.Entry(frm_target, textvariable=self.port_var, width=40).grid(
            row=1, column=1, sticky="w", padx=6, pady=6)
        ttk.Label(
            frm_target,
            text="例: 80 / 1-1000 / 22,80,443 / 1-100,443",
            foreground="gray").grid(row=1, column=2, sticky="w", padx=6)

        frm_ctl = ttk.Frame(self.root)
        frm_ctl.pack(fill="x", **pad)

        self.btn_start = ttk.Button(frm_ctl, text="开始扫描",
                                    command=self._on_start)
        self.btn_start.pack(side="left", padx=6)

        self.btn_stop = ttk.Button(frm_ctl, text="停止", state="disabled",
                                   command=self._on_stop)
        self.btn_stop.pack(side="left", padx=6)

        ttk.Label(frm_ctl, text="并发线程数:").pack(side="left", padx=(12, 4))
        self.workers_var = tk.IntVar(value=200)
        ttk.Spinbox(frm_ctl, from_=1, to=1000, width=6,
                    textvariable=self.workers_var).pack(side="left")

        self.progress = ttk.Progressbar(self.root, mode="determinate")
        self.progress.pack(fill="x", **pad)
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(self.root, textvariable=self.status_var).pack(anchor="w", **pad)

        frm_txt = ttk.LabelFrame(self.root, text="扫描结果")
        frm_txt.pack(fill="both", expand=True, **pad)
        self.result_text = scrolledtext.ScrolledText(
            frm_txt, height=18, state="disabled", font=("Consolas", 10))
        self.result_text.pack(fill="both", expand=True, padx=6, pady=6)

        tip = ("⚠️ 请仅扫描你拥有或已获授权的主机。未经授权扫描他人在中国可能违反《网络安全法》。")
        ttk.Label(self.root, text=tip, foreground="darkorange").pack(
            anchor="w", padx=10, pady=(0, 8))

    def _append_log(self, text):
        """往结果文本框追加一行（要先把只读状态临时打开）。"""
        self.result_text.configure(state="normal")
        self.result_text.insert("end", text + "\n")
        self.result_text.see("end")
        self.result_text.configure(state="disabled")

    def _clear_log(self):
        self.result_text.configure(state="normal")
        self.result_text.delete("1.0", "end")
        self.result_text.configure(state="disabled")

    def _on_start(self):
        target = self.target_var.get().strip()
        port_spec = self.port_var.get().strip()
        workers = self.workers_var.get()

        if not target or not port_spec:
            messagebox.showwarning("提示", "请填写目标和端口范围")
            return
        try:
            scanner._parse_port_spec(port_spec)
        except ValueError as e:
            messagebox.showerror("端口格式错误", str(e))
            return

        self._clear_log()
        self._append_log(f"开始扫描 {target}，端口 {port_spec} ...")
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.progress["value"] = 0
        self.status_var.set("扫描中 ...")

        self.scan_thread = threading.Thread(
            target=self._background_scan,
            args=(target, port_spec, workers),
            daemon=True,       
        )
        self.scan_thread.start()
        self.root.after(50, self._poll_queue)

    def _on_stop(self):
        messagebox.showinfo("停止", "请等待当前批次完成或直接关闭窗口。"
                                    "\n\n（进阶可自行实现“取消标志”来强制中断）")

   
    def _background_scan(self, target, port_spec, workers):
        """在独立线程里运行扫描，把输出消息放进队列。"""
        try:
            iface = scanner
            def progress(done, total, port):
                self.msg_queue.put(("progress", done, total))
                if done == 1 or done % 100 == 0:
                    self.msg_queue.put(("log", f"  已扫描 {done}/{total} ..."))

            ip, open_ports, all_results = scanner.scan_ports(
                target, port_spec,
                timeout=1.0,
                max_workers=workers,
                progress_callback=progress,
            )
         
            self.msg_queue.put(("done", ip, open_ports, len(all_results)))
        except Exception as e:
            self.msg_queue.put(("error", str(e)))

    def _poll_queue(self):
        """每隔几毫秒从队列里取消息并刷新界面。"""
        try:
            while True:
                msg = self.msg_queue.get_nowait()
                kind = msg[0]

                if kind == "progress":
                    _, done, total = msg
                    self.total_ports = total
                    pct = (done / total * 100) if total else 0
                    self.progress["value"] = pct
                    self.status_var.set(
                        f"扫描中 ... {done}/{total}  ({pct:.0f}%)")
                elif kind == "log":
                    self._append_log(msg[1])
                elif kind == "done":
                    _, ip, open_ports, total_count = msg
                    self.status_var.set(
                        f"扫描完成（{total_count} 个端口），共 {len(open_ports)} 个开放")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    self._print_final(ip, open_ports)
                    return  
                elif kind == "error":
                    self.status_var.set("扫描出错")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    messagebox.showerror("扫描出错", msg[1])
                    return
        except queue.Empty:
            pass 
        self.root.after(50, self._poll_queue)

    def _print_final(self, ip, open_ports):
        self._append_log("")
        self._append_log(f"目标 IP: {ip}")
        if not open_ports:
            self._append_log("  ✗ 未发现开放端口。")
            return
        for p in open_ports:
            self._append_log(f"  ✓ 端口 {p['port']:<6} 开放   →  {p['service']}")


def run():
    root = tk.Tk()
    ScannerApp(root)
    root.mainloop()
