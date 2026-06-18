package cmd

  import (
        "fmt"
        "os"

        "github.com/spf13/cobra"
        "golang.org/x/term"
        "secrets-vault-cli/internal/crypto"
        "secrets-vault-cli/internal/database"
  )

  var getCmd = &cobra.Command{
        Use:   "get [key]",
        Short: "Retrieve and decrypt a secret",
        Args:  cobra.ExactArgs(1),
        RunE: func(cmd *cobra.Command, args []string) error {
                name := args[0]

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

                encrypted, err := database.GetSecret(conn, name)
                if err != nil {
                        return fmt.Errorf("secret '%s' not found", name)
                }

                plaintext, err := crypto.Decrypt(key, encrypted)
                if err != nil {
                        return err
                }

                fmt.Println(string(plaintext))
                return nil
        },
  }

  func init() {
        rootCmd.AddCommand(getCmd)
  }
