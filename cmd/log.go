package cmd

import (
	"github.com/spf13/cobra"
	"secrets-vault-cli/internal/database"
)

var logCmd = &cobra.Command{
	Use:   "log",
	Short: "Print the audit trail",
	RunE: func(cmd *cobra.Command, args []string) error {
		conn, err := database.Connect()
		if err != nil {
			return err
		}
		defer conn.Close(cmd.Context())

		return database.GetAuditLog(conn)
	},
}

func init() {
	rootCmd.AddCommand(logCmd)
}
