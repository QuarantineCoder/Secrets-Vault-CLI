package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"
)

var addCmd = &cobra.Command{
	Use:   "add [key]",
	Short: "Add or update a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		conn, key, err := authenticate(cmd)
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		fmt.Print("Enter secret value: ")
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}

		encrypted, err := crypto.Encrypt(key, value)
		if err != nil {
			return err
		}

		if err := database.AddSecret(conn, name, encrypted); err != nil {
			return err
		}

		if err := database.LogAction(conn, "add", name); err != nil {
			return err
		}

		fmt.Printf("Secret '%s' saved.\n", name)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(addCmd)
}
