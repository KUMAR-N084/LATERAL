"""The demo intranet's documents. Corvane Instruments is a made-up company; every name, figure and date here is invented
so that the portal has something realistic to open, refuse and download. Nothing here is real data."""

# access: "all" (every employee), "dept" (the owning department, and portal admins), "admin" (portal admins only)
DOCUMENTS = [
    dict(doc_id="handbook-2026", title="Staff handbook 2026", dept="hr", access="all", kind="Policy", updated="2026-04-02",
         body="Working hours are 09:00 to 17:30, Monday to Friday. Flexible starts between 08:00 and 10:00 are agreed with your "
              "team lead. Leave requests go through your team lead at least five working days ahead. Visitors sign in at reception "
              "and wear a visitor badge at all times."),
    dict(doc_id="holiday-calendar", title="Holiday calendar 2027", dept="hr", access="all", kind="Calendar", updated="2026-11-20",
         body="Fourteen company holidays are planned for 2027. The full list, with the two floating holidays each person may "
              "choose, is pinned on the noticeboard by the canteen."),
    dict(doc_id="canteen-menu", title="Canteen menu, this week", dept="facilities", access="all", kind="Notice", updated="2026-12-07",
         body="Monday: lemon rice and curd. Tuesday: vegetable pulao. Wednesday: chapati and dal. Thursday: bisi bele bath. "
              "Friday: chef's choice. Tea at 11:00 and 16:00."),
    dict(doc_id="safety-induction", title="Workshop safety induction", dept="production", access="all", kind="Guide", updated="2026-07-15",
         body="Safety glasses are worn on the workshop floor at all times. Report every near miss to the shift supervisor the same "
              "day; nobody is blamed for reporting."),
    dict(doc_id="q3-production", title="Q3 production summary", dept="production", access="dept", kind="Report", updated="2026-10-09",
         body="Output of the CV-200 sensor line rose over the quarter while rework fell. Line 2 stopped for two days in August for "
              "a planned calibration. Figures in this summary are invented for the demo."),
    dict(doc_id="supplier-prices", title="Supplier price list", dept="procurement", access="dept", kind="Sheet", updated="2026-09-30",
         body="Negotiated unit prices for printed circuit boards, enclosures and connectors for the current contract year. "
              "Prices are fictional."),
    dict(doc_id="payroll-nov", title="Payroll summary, November", dept="finance", access="dept", kind="Report", updated="2026-11-29",
         body="Totals by department for the November payroll run. Individual pay is not in this summary. All amounts are invented."),
    dict(doc_id="salary-bands", title="Salary bands 2026-27", dept="hr", access="dept", kind="Policy", updated="2026-06-01",
         body="Pay bands by grade, reviewed every April. Bands in this demo document are invented."),
    dict(doc_id="network-plan", title="Office network plan", dept="it", access="admin", kind="Diagram", updated="2026-08-18",
         body="Two office floors, one guest network kept apart from the staff network, and a server room on the ground floor. "
              "This is a made-up plan for the demo."),
    dict(doc_id="board-minutes", title="Board minutes, October", dept="management", access="admin", kind="Minutes", updated="2026-10-28",
         body="The board reviewed the export order pipeline and approved the second test bench. Invented for the demo."),
]
BY_ID = {d["doc_id"]: d for d in DOCUMENTS}
DEPARTMENTS = {"hr": "People & HR", "facilities": "Facilities", "production": "Production", "procurement": "Procurement",
               "finance": "Finance", "it": "IT", "management": "Management"}

NOTICES = [
    ("Fire drill on Thursday", "The alarm will sound at 11:30 for about ten minutes. Leave by the nearest exit and meet at the gate."),
    ("New test bench", "The second CV-200 test bench arrives next week. Production will share the booking sheet."),
    ("Password reminder", "IT will never ask for your password by phone or e-mail. If someone does, tell IT."),
]


def can_open(user: dict, doc: dict) -> bool:
    if user["role"] == "admin" or doc["access"] == "all":
        return True
    return doc["access"] == "dept" and user.get("department") == doc["dept"]
