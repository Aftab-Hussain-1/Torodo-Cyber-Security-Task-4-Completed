# Task 4: SBOM Vulnerability Triage Tool

## Summary for management (situation on 1 December 2026)

**What is the danger?**
Our booking website and booking service are built from many ready-made software parts. We checked them against published security warnings and found 41 known weaknesses. Both systems are open to anyone on the internet.

Three of these weaknesses are already being used by attackers elsewhere. All three are on the booking website. If they are used against us, outsiders could take control of parts of the website or get into customer accounts and files. That could stop ticket sales, expose customer details and damage trust.

Four fixes are already past their deadline, including one of the three attacked weaknesses.

**What we ask for**

1. **Web team, at once:** update the part behind the most serious attacked weakness. Its deadline was 9 November.
2. **Web team, by 8 December:** update the other two parts that are under attack.
3. **Web and Platform teams, by 31 December:** complete the next two updates in our table, and plan the remaining ones.
4. **Time for testing:** one of the urgent updates is a big version change, so it needs extra testing before release.
5. **A decision on parts with no fix:** for six weaknesses no safe version exists yet. The teams need approval to replace the part, switch off the feature or add other protection.

**What happens if we wait?**
The attacked weaknesses are the easiest way in for a criminal. Delay raises the chance of an outage or a data leak during the holiday travel season.
