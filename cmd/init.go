package cmd

import (
	"fmt"

	"os"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"

	"github.com/spf13/cobra"
	"golang.org/x/term"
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

		salt, err := crypto.NewSalt()
		if err != nil {
			return err
		}

		key := crypto.DeriveKey(string(password), salt)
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
