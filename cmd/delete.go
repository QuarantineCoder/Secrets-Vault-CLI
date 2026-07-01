package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"secrets-vault-cli/internal/database"
)

var deleteCmd = &cobra.Command{
	Use:   "delete [key]",
	Short: "Delete a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		conn, _, err := authenticate(cmd)
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		deleted, err := database.DeleteSecret(conn, name)
		if err != nil {
			return err
		}
		if deleted == 0 {
			return fmt.Errorf("secret '%s' not found", name)
		}

		if err := database.LogAction(conn, "delete", name); err != nil {
			return err
		}

		fmt.Printf("Secret '%s' deleted.\n", name)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(deleteCmd)
}
