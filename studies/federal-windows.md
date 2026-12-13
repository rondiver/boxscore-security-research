# How common is a three-day deadline?

**162 of 207 catalog additions had a three-day federal remediation window** in the 180 days ending December 11, 2026. The other 45 had 14 days.

![Share of CISA catalog additions with three days between listing and the federal due date, in six consecutive 30-day periods. The share ranged from 63.6% to 96.7%.](../figures/federal-windows.svg)

The final 30 days look different depending on the comparison. The share was 80.9%, up from 67.5% in the prior 30 days. Across the 150 days before that final period, it was already 77.5%. The six periods show no steady rise.

[Download the 207 records](../data/federal-windows.csv) · [See the six periods](../data/periods.csv) · [Inspect the calculation](../reproduce.py)

## Calculation

We used the dates in the December 11 catalog, including prior corrections. The six 30-day periods cover June 15 through December 11, 2026 inclusive. Each catalog entry contributes once to its listing period. Dividing 162 by 207 gives 78.3% for the full window. Averaging six percentages would give a quieter period as much weight as a busy one.

The interval describes federal deadlines in calendar days. It cannot measure actual remediation time. [Methods](../METHODS.md)
