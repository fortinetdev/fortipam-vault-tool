/*
Copyright © 2025 Tianlei Wang @Fortinet

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package cmd

import (
	"fmt"

	cmd_utility "fvault/cmd/utility"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var input string

func NewWrite() *cobra.Command {
	writeCmd := &cobra.Command{
		Use:   "write",
		Short: "Add/Update resource",
	}
	writeCmd.PersistentFlags().StringVarP(&input, "input", "i", "",
		"[Advanced] Use a json file as the request body.")
	viper.BindPFlag("input", writeCmd.PersistentFlags().Lookup("input"))
	return writeCmd
}

func WriteArgs(cmd *cobra.Command, args []string) error {
	cmd_utility.InitConfigFile()
	file := viper.GetString("input")
	if file != "" && len(args) == 0 { //fpam write [resource] -i file
		return nil
	}
	err := cobra.MinimumNArgs(1)(cmd, args)
	if err != nil {
		return err
	} else if file != "" {
		return fmt.Errorf("Input flag is incompatible with with [path/id]\n" +
			"Please use \"fpam write [resource] -i file\"\n")
	}
	return nil
}
