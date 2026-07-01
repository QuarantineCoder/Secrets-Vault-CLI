package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"
)

// authenticate prompts for the master password, opens a database connection,
// and verifies the password against the stored fingerprint. On success it
// returns an open connection and the derived AES key; the caller owns the
// connection and must close it.
func authenticate(cmd *cobra.Command) (*pgx.Conn, []byte, error) {
	fmt.Print("Enter master password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return nil, nil, err
	}

	conn, err := database.Connect()
	if err != nil {
		return nil, nil, err
	}

	salt, fingerprint, err := database.GetMeta(conn)
	if err != nil {
		conn.Close(cmd.Context())
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, fmt.Errorf("vault not initialized — run 'vault init' first")
		}
		return nil, nil, err
	}

	key := crypto.DeriveKey(string(password), salt)
	for i := range password {
		password[i] = 0
	}
	if crypto.Fingerprint(key) != fingerprint {
		conn.Close(cmd.Context())
		return nil, nil, fmt.Errorf("wrong password")
	}

	return conn, key, nil
}
