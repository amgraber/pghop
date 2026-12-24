# pghop documentation

pghop shows which releases of your PostgreSQL extensions work together, and how to upgrade them and PostgreSQL in the right order. It connects read-only.

## Learn

- [Tutorial](tutorial.md): take a broken lab database from PostgreSQL 16 to 18 in 20 minutes
- [How it decides](how-it-decides.md): flow diagrams of a check, the plan and the choice of extension releases

## Use

- [Supported extensions](extensions.md): which ones, which versions, and what is known about each
- [Tested combinations](tested-combinations.md): extensions that were upgraded together for real
- [Commands](commands.md): every option, exit code and output format
- [Audits](compliance.md): patch deadlines, accepted risks and a dated report
- [Troubleshooting](troubleshooting.md): messages you may see and what to do

## Understand

- [System design](design.md): parts, data, trust and the reasons behind them
- [Failures people reported](real-failures.md): what was tested, how, and what was not
- [Rules format](rules-format.md): write or change what pghop knows

Found a wrong or missing rule? [Open an issue](https://github.com/amgraber/pghop/issues).
