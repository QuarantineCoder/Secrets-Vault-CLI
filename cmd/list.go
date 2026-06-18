package cmd

import (
	"fmt"

	"secrets-vault-cli/internal/database"

	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all secret names",
	RunE: func(cmd *cobra.Command, args []string) error {
		conn, err := database.Connect()
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		names, err := database.ListSecrets(conn)
		if err != nil {
			return err
		}

		if len(names) == 0 {
			fmt.Println("No secrets stored.")
			return nil
		}

		for _, name := range names {
			fmt.Println(name)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}
