package clihelp

import (
	"fmt"
	"io"
)

type Item struct {
	Name        string
	Description string
}

type Section struct {
	Title string
	Items []Item
}

func Print(output io.Writer, heading, usage string, sections ...Section) error {
	if _, err := fmt.Fprintln(output, heading); err != nil {
		return err
	}
	if usage != "" {
		if _, err := fmt.Fprintf(output, "\nUsage: %s\n", usage); err != nil {
			return err
		}
	}
	for _, section := range sections {
		if section.Title != "" {
			if _, err := fmt.Fprintf(output, "\n%s:\n", section.Title); err != nil {
				return err
			}
		}
		for _, item := range section.Items {
			if _, err := fmt.Fprintf(output, "%-38s - %s\n", item.Name, item.Description); err != nil {
				return err
			}
		}
	}
	return nil
}
