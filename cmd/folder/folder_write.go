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
	"net/http"
	"fvault/cmd/root"
	"fvault/cmd/utility"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var long_write_note string = `Add/Update a folder in FortiPAM

fvault write folder [path]:
	Create a non root folder under path
	The created folder will inherit parent folder's setting
fvault write folder -i [filename]:
	JSON file must contain "id" and "name", for all the required keys/fields please refer to https://fndn.fortinet.net/index.php?/fortiapi/3047-fortipam/4874/3047/secret/
	Incompatible with [path/id] usage
`

func NewFolderWrite() *cobra.Command {
	folderWriteCmd := &cobra.Command{
		Use:	"folder [path] [flags]",
		Short:	"Add/Update a folder in FortiPAM",
		Long:	long_write_note,
		Args:	cmd.WriteArgs,
		Run:	folderWriteRun,
	}
	return folderWriteCmd
}

func folderWriteRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Secret write"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
		return
	}

	var id int32 = 0
	var is_id bool = false
	is_update := true
	json_file := viper.GetString("input")
	var api_body interface{}
	var body map[string]interface{}
	var fld_intf interface{}
	var fld_resp *http.Response
	var fld_err error
	var err error
	client, auth := cmd_utility.NewFpamApiClient()

	if auth == nil {
		return
	}
	if json_file != "" {
		api_body, err = cmd_utility.UnmarshalJsonFile(json_file)
		body = api_body.(map[string]interface{})
		if err != nil {
			cmd.Println(err.Error())
			return
		}
		//add some simple body checks here
		if body["id"] == nil {
			cmd.Println("Invalid JSON body: cannot find folder id\n")
			return
		} else if body["name"] == nil {
			cmd.Println("Invalid JSON body: cannot find folder name")
			return
		}
		id = int32(body["id"].(float64))
		is_id = true
	} else {
		id, is_id, _ = GetFolderId(client, auth, args[0])
	}

	if (id > 0) {
		fld_intf, fld_resp, fld_err = client.SecretfolderApi.CmdbSecretFolderIdGet(auth, id, nil)
		if fld_resp == nil || fld_resp.StatusCode != 200 {
			is_update = false
		}
	} else {
		is_update = false
	}

	if is_update {
		if json_file == "" {
			cmd.Printf("%s Failed: update folder must -i flag\n",
				   cmdPrefix)
			return
		}
		_, fld_resp, fld_err = client.SecretfolderApi.CmdbSecretFolderIdPut(auth, api_body, id, nil)
		if fld_resp == nil || fld_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(fld_resp, fld_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		cmd.Printf("Updated folder id: %d\n", id)
	} else {
		fld_name := ""
		if json_file == "" {
			if is_id {
				cmd.Printf("%s Failed: Cannot create a new secret without folder info, please use path instead of id\n",
					   cmdPrefix)
				return
			}
			name, parent := cmd_utility.SplitPath(args[0])
			if parent == "" {
				cmd.Printf("%s Failed: Root folder can only be created with -i flag\n",
					   cmdPrefix)
				return
			}
			pfolder_id, _, err := GetFolderId(client, auth, parent)
			if err != nil {
				cmd.Println(err.Error())
				return
			}
			api_body, err = GetFolderPostBody(pfolder_id, name)
			if err != nil {
				cmd.Println(err.Error())
				return
			}
			fld_name = name
		} else {
			fld_name = body["name"].(string)
		}

		fld_intf, fld_resp, fld_err = client.SecretfolderApi.CmdbSecretFolderPost(auth, api_body, nil)
		if fld_resp == nil || fld_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(fld_resp, fld_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		id = int32(fld_intf.(map[string]interface{})["mkey"].(float64))
		cmd.Printf("Added \"%s\"	folder id: %d\n",
			   fld_name, id)
	}
}
