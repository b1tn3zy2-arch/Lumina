# Runbook: PostgreSQL Down

**Alert:** `pg_up == 0` for 1 minute
**Severity:** P0 (service unavailable)

## Steps

1. **Check PostgreSQL container**
   ```bash
   docker ps | grep postgres
   docker logs lumina-postgres-1 --tail 100
   ```

2. **Check disk space**
   ```bash
   df -h /var/lib/postgresql/data
   ```

3. **Check connections**
   ```bash
   # If connection spike:
   SELECT count(*) FROM pg_stat_activity;
   ```

4. **Attempt restart**
   ```bash
   docker restart lumina-postgres-1
   ```

5. **If corrupt: restore from backup**
   ```bash
   # Find latest backup
   ls -lt /backup/lumina/*.tar.gz.gpg
   
   # Decrypt and restore
   gpg --decrypt /backup/lumina/20260115_020000.tar.gz.gpg | \
     tar xz -C /tmp/restore
   pg_restore -Fc -d lumina /tmp/restore/lumina.dump
   ```

6. **Failover to replica** (Phase 2+)
   ```bash
   # Promote replica
   kubectl exec cnpg-cluster-1 -- pg_ctl promote
   ```

7. **Update status page**
8. **Post-mortem**
