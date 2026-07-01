# Runbook: High Error Rate

**Alert:** Error rate > 1% for 5 minutes
**Severity:** P1 (partial service degradation)

## Steps

1. **Check Grafana dashboard**
   `grafana.lumina.io/d/server-overview`
   Identify which endpoint has errors.

2. **Check recent deploys**
   ```bash
   kubectl rollout history deployment/lumina-server
   ```
   Rollback if error started after deploy:
   ```bash
   kubectl rollout undo deployment/lumina-server
   ```

3. **Check database**
   ```bash
   # Slow queries
   SELECT pid, now() - pg_stat_activity.query_start AS duration,
          query, state
   FROM pg_stat_activity
   WHERE state != 'idle'
   ORDER BY duration DESC
   LIMIT 10;
   ```

4. **Check application logs**
   ```bash
   # Loki query:
   {service="lumina-server"} |= "ERROR" |= "level=error"
   ```

5. **If application bug:**
   - Create GitHub issue with trace_id
   - Deploy fix through normal CI
   - Update status page

6. **Post-mortem**
   - 5 Whys analysis
   - Action items with owners
