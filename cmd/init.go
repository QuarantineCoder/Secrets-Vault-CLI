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

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize the vault with a master password",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Print("Enter master password: ")
		password, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}

		conn, err := database.Connect()
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		if err := database.Migrate(conn); err != nil {
			return err
		}

		// Refuse to re-initialize: a second meta row would leave existing
		// secrets undecryptable (they were encrypted under the first salt).
		if _, _, err := database.GetMeta(conn); err == nil {
			return fmt.Errorf("vault already initialized")
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		salt, err := crypto.NewSalt()
		if err != nil {
			return err
		}

		key := crypto.DeriveKey(string(password), salt)
		for i := range password {
			password[i] = 0
		}
		fingerprint := crypto.Fingerprint(key)

		if err := database.SaveMeta(conn, salt, fingerprint); err != nil {
			return err
		}

		fmt.Println("Vault initialized.")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(initCmd)
}
