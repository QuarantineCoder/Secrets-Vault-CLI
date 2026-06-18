package database

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
)

func Connect() (*pgx.Conn, error) {
	url := os.Getenv("VAULT_DATABASE_URL")
	if url == "" {
		return nil, fmt.Errorf("VAULT_DATABASE_URL environment variable not set")
	}
	return pgx.Connect(context.Background(), url)
}

func Migrate(conn *pgx.Conn) error {
	sql, err := os.ReadFile("migrations/001_init.sql")
	if err != nil {
		return fmt.Errorf("could not read migration file: %w", err)
	}
	_, err = conn.Exec(context.Background(), string(sql))
	return err
}

func SaveMeta(conn *pgx.Conn, salt []byte, fingerprint string) error {
	_, err := conn.Exec(context.Background(),
		"INSERT INTO vault_meta (salt, fingerprint) VALUES ($1, $2)",
		salt, fingerprint,
	)
	return err
}

func GetMeta(conn *pgx.Conn) (salt []byte, fingerprint string, err error) {
	row := conn.QueryRow(context.Background(),
		"SELECT salt, fingerprint FROM vault_meta LIMIT 1",
	)
	err = row.Scan(&salt, &fingerprint)
	return
}

func AddSecret(conn *pgx.Conn, name string, value []byte) error {
	_, err := conn.Exec(context.Background(),
		"INSERT INTO secrets (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = $2",
		name, value,
	)
	return err
}

func GetSecret(conn *pgx.Conn, name string) ([]byte, error) {
	var value []byte
	err := conn.QueryRow(context.Background(),
		"SELECT value FROM secrets WHERE name = $1",
		name,
	).Scan(&value)
	return value, err
}

func ListSecrets(conn *pgx.Conn) ([]string, error) {
	rows, err := conn.Query(context.Background(),
		"SELECT name FROM secrets ORDER BY name",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func DeleteSecret(conn *pgx.Conn, name string) error {
	_, err := conn.Exec(context.Background(),
		"DELETE FROM secrets WHERE name = $1",
		name,
	)
	return err
}

func LogAction(conn *pgx.Conn, action, secretName string) error {
	_, err := conn.Exec(context.Background(),
		"INSERT INTO audit_log (action, secret_name) VALUES ($1, $2)",
		action, secretName,
	)
	return err
}

func GetAuditLog(conn *pgx.Conn) error {
	rows, err := conn.Query(context.Background(),
		"SELECT performed_at, action, secret_name FROM audit_log ORDER BY performed_at",
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var performedAt time.Time
		var action, secretName string
		if err := rows.Scan(&performedAt, &action, &secretName); err != nil {
			return err
		}
		fmt.Printf("%s  %-10s  %s\n", performedAt.Format("2006-01-02 15:04:05"), action, secretName)
	}
	return nil
}
