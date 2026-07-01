package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"secrets-vault-cli/internal/crypto"
	"secrets-vault-cli/internal/database"
)

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export all secrets as KEY=VALUE pairs",
	RunE: func(cmd *cobra.Command, args []string) error {
		conn, key, err := authenticate(cmd)
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		secrets, err := database.GetAllSecrets(conn)
		if err != nil {
			return err
		}

		for _, s := range secrets {
			plaintext, err := crypto.Decrypt(key, s.Value)
			if err != nil {
				return err
			}
			fmt.Printf("%s=%s\n", s.Name, string(plaintext))
		}

		if err := database.LogAction(conn, "export", ""); err != nil {
			return err
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(exportCmd)
}
