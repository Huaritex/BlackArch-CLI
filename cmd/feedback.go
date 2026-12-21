package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/spf13/cobra"
)

func init() {
	feedback := &cobra.Command{Use: "feedback", Short: "Gestiona valoraciones locales de herramientas"}
	feedback.AddCommand(
		&cobra.Command{Use: "set <herramienta> <useful|not-useful>", Short: "Guarda una valoración explícita", Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				if args[1] != "useful" && args[1] != "not-useful" {
					return fmt.Errorf("indicá useful o not-useful")
				}
				return updateFeedback(cmd, args[0], func(ctx context.Context, db *store.DB) error {
					return db.SetToolFeedback(ctx, args[0], args[1] == "useful")
				})
			}},
		&cobra.Command{Use: "remove <herramienta>", Short: "Borra una valoración local", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return updateFeedback(cmd, args[0], func(ctx context.Context, db *store.DB) error {
					return db.RemoveToolFeedback(ctx, args[0])
				})
			}},
		&cobra.Command{Use: "list", Short: "Muestra las valoraciones guardadas", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				db, err := openExistingDB(cmd.Context())
				if err != nil {
					return err
				}
				defer db.Close()
				items, err := db.ListToolFeedback(cmd.Context())
				if err != nil {
					return err
				}
				if jsonOutput {
					return writeJSON(cmd, items)
				}
				if len(items) == 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "No hay valoraciones guardadas.")
				}
				for _, item := range items {
					label := "no útil"
					if item.Useful {
						label = "útil"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", item.Tool, label)
				}
				return nil
			}},
	)
	rootCmd.AddCommand(feedback)
}

func updateFeedback(cmd *cobra.Command, name string, update func(context.Context, *store.DB) error) error {
	db, err := openExistingDB(cmd.Context())
	if err != nil {
		return err
	}
	defer db.Close()
	if err := update(cmd.Context(), db); err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, map[string]string{"tool": name})
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Valoraciones actualizadas para %q.\n", name)
	return nil
}

// Personalization swaps adjacent candidates once, preserving exact names and
// the original candidate set. A rating cannot move a tool several positions.
func applyToolFeedback(query string, recs []assist.Recommendation, feedback []store.ToolFeedback) bool {
	preference := make(map[string]int, len(feedback))
	for _, item := range feedback {
		preference[item.Tool] = -1
		if item.Useful {
			preference[item.Tool] = 1
		}
	}
	changed := false
	query = strings.TrimSpace(query)
	for i := 0; i+1 < len(recs); i++ {
		left, right := recs[i].Tool.Name, recs[i+1].Tool.Name
		if strings.EqualFold(query, left) || strings.EqualFold(query, right) {
			continue
		}
		if preference[right] > preference[left] {
			recs[i], recs[i+1] = recs[i+1], recs[i]
			changed = true
			i++
		}
	}
	return changed
}
