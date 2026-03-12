import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QFileDialog

from database.db import Rec0nxDB
from main import run_pipeline_for_targets


class Rec0nxWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.db = Rec0nxDB()
        self.setWindowTitle("Rec0nx Dashboard")
        self.resize(900, 500)

        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "Target",
            "Open Ports",
            "Vulns",
            "SSL Flags",
            "WAF",
        ])

        self.scan_button = QPushButton("Run Scan (targets.txt)")
        self.scan_button.clicked.connect(self.choose_targets)

        layout = QVBoxLayout()
        layout.addWidget(self.scan_button)
        layout.addWidget(self.table)

        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)

        self.refresh_table()

    def refresh_table(self) -> None:
        data = self.db.fetch_summary()
        self.table.setRowCount(len(data))
        for row_idx, row in enumerate(data):
            for col_idx, value in enumerate(row):
                self.table.setItem(row_idx, col_idx, QTableWidgetItem(str(value)))

    def choose_targets(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select target list", filter="Text Files (*.txt)")
        if not path:
            return
        with open(path, "r", encoding="utf-8") as f:
            targets = [line.strip() for line in f if line.strip()]
        run_pipeline_for_targets(targets)
        self.refresh_table()


def launch():
    app = QApplication(sys.argv)
    window = Rec0nxWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    launch()
