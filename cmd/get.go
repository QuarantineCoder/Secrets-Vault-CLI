package cmd

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/spf13/cobra"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"
)

var getCmd = &cobra.Command{
	Use:   "get [key]",
	Short: "Retrieve and decrypt a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		conn, key, err := authenticate(cmd)
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		encrypted, err := database.GetSecret(conn, name)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("secret '%s' not found", name)
			}
			return err
		}

		plaintext, err := crypto.Decrypt(key, encrypted)
		if err != nil {
			return err
		}

		if err := database.LogAction(conn, "get", name); err != nil {
			return err
		}

		fmt.Println(string(plaintext))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(getCmd)
}
