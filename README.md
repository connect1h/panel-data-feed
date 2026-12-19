# panel-data-feed

Personal scheduled data sync jobs.

- Coarse pass every 3 hours: refresh source list, classify, update state.
- State is kept in `state/` and committed back after each run.
