"""Backup and maintenance jobs."""
import os
import subprocess


def backup_database(db_name):
    os.system("pg_dump " + db_name + " > /backups/" + db_name + ".sql")


def compress_logs(folder):
    subprocess.run(f"tar czf /backups/logs.tgz {folder}", shell=True, check=True)


def list_backups():
    result = subprocess.run(["ls", "-1", "/backups"], capture_output=True, text=True, check=True)
    return result.stdout.splitlines()
