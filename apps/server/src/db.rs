use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::path::Path;
use std::time::Duration;

const MIGRATIONS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../migrations");

#[derive(Debug, Clone)]
pub struct DbPool {
    pub pool: PgPool,
}

impl DbPool {
    pub async fn connect(database_url: &str) -> anyhow::Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;
        Ok(Self { pool })
    }

    pub async fn run_migrations(&self) -> anyhow::Result<()> {
        let dir = Path::new(MIGRATIONS_DIR);
        if !dir.exists() {
            tracing::warn!("Migrations directory not found: {}", MIGRATIONS_DIR);
            return Ok(());
        }

        let mut read_dir = tokio::fs::read_dir(dir).await
            .map_err(|e| anyhow::anyhow!("Failed to read migrations dir: {e}"))?;
        let mut sql_files: Vec<_> = Vec::new();
        loop {
            let entry = read_dir.next_entry().await
                .map_err(|e| anyhow::anyhow!("Failed to read entry: {e}"))?;
            match entry {
                Some(e) => {
                    if e.path().extension().map(|e| e == "sql").unwrap_or(false) {
                        sql_files.push(e.path());
                    }
                }
                None => break,
            }
        }
        sql_files.sort();

        for path in &sql_files {
            tracing::info!("Running migration: {}", path.display());
            let sql = tokio::fs::read_to_string(path).await
                .map_err(|e| anyhow::anyhow!("Failed to read {}: {e}", path.display()))?;

            let cleaned: String = sql.lines()
                .filter(|line| !line.trim().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");

            if cleaned.trim().is_empty() {
                continue;
            }

            match sqlx::raw_sql(&cleaned).execute(&self.pool).await {
                Ok(_) => {}
                Err(e) => {
                    let is_dup = e.as_database_error()
                        .and_then(|d| d.code())
                        .map(|c| matches!(c.as_ref(), "42P07" | "42710" | "42P16"))
                        .unwrap_or(false);
                    if !is_dup {
                        return Err(anyhow::anyhow!("Migration {} failed: {e}", path.display()));
                    }
                    tracing::debug!("Skipping duplicate object in {}", path.display());
                }
            }
        }

        tracing::info!("All database migrations applied successfully");
        Ok(())
    }
}
