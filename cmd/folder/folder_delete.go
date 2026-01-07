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
package folder_cmd

import (
	"fvault/cmd/utility"

	"github.com/spf13/cobra"
)

func NewFolderDelete() *cobra.Command {
	folderDeleteCmd := &cobra.Command {
		Use:	"folder [path/id] [flags]",
		Short:	"Delete a folder in FortiPAM\n",
		Long:	"Delete a folder in FortiPAM\n",
		Args:	cobra.ExactArgs(1),
		Run:	folderDeleteRun,
	}

	return folderDeleteCmd
}

func folderDeleteRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Folder delete"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
		return
	}
	client, auth := cmd_utility.NewFpamApiClient()
	if auth == nil {
		return
	}
	id, _, err := GetFolderId(client, auth, args[0])
	if err != nil {
		cmd.Println(err.Error())
		return
	}

	_, fld_resp, fld_err := client.SecretfolderApi.CmdbSecretFolderIdDelete(auth, id, nil)
	if fld_resp == nil || fld_resp.StatusCode != 200 {
		err := cmd_utility.GetFailedMsg(fld_resp, fld_err, cmdPrefix)
		cmd.Printf("%s\n", err)
		return
	}
	cmd.Printf("Deleted folder id: %d\n", id)
}
