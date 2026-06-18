package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"
)

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export all secrets as KEY=VALUE pairs",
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

		salt, fingerprint, err := database.GetMeta(conn)
		if err != nil {
			return fmt.Errorf("vault not initialized — run 'vault init' first")
		}

		key := crypto.DeriveKey(string(password), salt)
		if crypto.Fingerprint(key) != fingerprint {
			return fmt.Errorf("wrong password")
		}

		names, err := database.ListSecrets(conn)
		if err != nil {
			return err
		}

		for _, name := range names {
			encrypted, err := database.GetSecret(conn, name)
			if err != nil {
				return err
			}
			plaintext, err := crypto.Decrypt(key, encrypted)
			if err != nil {
				return err
			}
			fmt.Printf("%s=%s\n", name, string(plaintext))
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(exportCmd)
}
