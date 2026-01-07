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
	"os"
	"net/http"
	"strconv"

	"fvault/cmd/utility"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var long_read_note string = `Retrieve folder information in FortiPAM

Usage without flags:
The current folder's name, id, and current user's permission will be displayed
If there are sub folders/secrets under the folder, they will be displayed as well
When no id/path is given, then all visible root folders will be displayed

-o, --output:
If verbose flag is not given, then the permission related information is stored to the file
Otherwise, all information about the folder will be stored
Note if path/id is not given, -o flag doesn't take any effect
`

func NewFolderRead() *cobra.Command {
	folderReadCmd := &cobra.Command{
		Use:	"folder [path/id] [flags]",
		Short:	"Retrieve folder information in FortiPAM\n",
		Long :	long_read_note,
		Args: cobra.MaximumNArgs(1),
		Run: folderReadRun,
	}
	return folderReadCmd
}

func folderDirList(intf []interface{}, fname string) []interface{} {
	var sub_intf []interface{}

	if fname == "" {
		for _, v := range intf {
			sub := v.(map[string]interface{})
			filtered := make(map[string]interface{})
			id := int(sub["id"].(float64))
			name := sub["name"].(string)
			perm := sub["permissions"].(map[string]interface{})["user"].(string)

			filtered["name"] = name
			filtered["id"] = id
			filtered["permission"] = perm
			sub_intf = append(sub_intf, filtered)
		}
	}
	return sub_intf
}

func folderFormatedPrintHelper(in string, src []rune, start int, end int) string {
	src_len := len(src)
	dot_space := 3
	buf := []rune(in)

	if src_len + start >= end -1 {
		for i := 0; i < (end - start) - dot_space - 1; i ++ {
			buf[start + i] = src[i]
		}
		for i:= 2; i <= dot_space + 1; i ++ { //leave a white space
			buf[end - i] = rune('.')
		}
	} else {
		for i := 0; i < src_len; i ++ {
			buf[start + i] = src[i]
		}
	}
	return string(buf)
}

func folderFormatedString(prefix string, id int, name string, permission string) string {
	//Print matches str "                ID        Name                        Permission" 
	s := "                                                                                        "
	s_len := len(s)
	num_space := 16
	id_start := num_space ///show max 16 chars
	name_start := id_start + (num_space/2) + len("ID") //show max 32 chars
	permission_start := name_start + (num_space*3/2) + len("Name")

	id_str := strconv.Itoa(id)
	s = folderFormatedPrintHelper(s, []rune(prefix), 0, id_start)
	s = folderFormatedPrintHelper(s, []rune(id_str), id_start, name_start)
	s = folderFormatedPrintHelper(s, []rune(name), name_start, permission_start)
	s = folderFormatedPrintHelper(s, []rune(permission), permission_start, s_len)
	return s
}

func folderReadRespParse(cmd *cobra.Command, resp map[string]interface{}, fname string) {
	if viper.GetBool("verbose") {
		if fname == "" {
			resp_str := cmd_utility.Json2String(resp)
			cmd.Println(resp_str)
		} else {
			jsonString := cmd_utility.Map2Json(resp)
			err := os.WriteFile(fname, jsonString, 0660)
			if err != nil {
				panic(err.Error())
			}
		}
	} else {
		result := resp["results"].([]interface{})[0].(map[string]interface{})
		filtered := make(map[string]interface{})
	
		filtered["id"] = result["id"]
		filtered["name"] = result["name"]
		filtered["inherit-permission"] = result["inherit-permission"]
		filtered["user-permission"] = result["user-permission"]
		filtered["group-permission"] = result["group-permission"]
		filtered["permissions"] = result["permissions"]

		if fname == "" {
			cmd.Printf("                ID        Name                        Permission\n")
			cmd.Println(folderFormatedString("Folder", int(filtered["id"].(float64)), filtered["name"].(string), 
							 filtered["permissions"].(map[string]interface{})["user"].(string)) + "\n")
		} else {
			jsonString := cmd_utility.Map2Json(filtered)
			err := os.WriteFile(fname, jsonString, 0660)
			if err != nil {
				panic(err.Error())
			}
		} 
	}
}

func folderSubPrint(cmd *cobra.Command, intf []interface{}, ent_type string) {
	for _, v := range intf {
		sub := v.(map[string]interface{})
		cmd.Println(folderFormatedString(ent_type, sub["id"].(int), sub["name"].(string), 
						 sub["permission"].(string)))
	}
}

func folderReadRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Folder read"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
		return
	}

	var intf interface{}
	var resp *http.Response
	var err error
	var id int32
	fname := viper.GetString("output")

	client, auth := cmd_utility.NewFpamApiClient()
	if auth == nil {
		return
	}
	if len(args) == 1 {
		id, _, err = GetFolderId(client, auth, args[0])
		if err != nil {
			cmd.Println(err.Error())
			return
		}
	} else {
		id = 0
	}

	if id != 0 {
		intf, resp, err = client.SecretfolderApi.CmdbSecretFolderIdGet(auth, id, nil)
		if resp == nil || resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(resp, err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		folderReadRespParse(cmd, intf.(map[string]interface{}), fname)
	}

	intf, resp, err = client.SecretfolderApi.CmdbSecretFolderListGet(auth, id)
	if resp == nil || resp.StatusCode != 200 {
		err_msg := cmd_utility.GetFailedMsg(resp, err, cmdPrefix)
		cmd.Println(err_msg)
		return
	}
	sub_folder := folderDirList(intf.(map[string]interface{})["results"].([]interface{}), fname)

	intf, resp, err = client.SecretdatabaseApi.CmdbSecretDatabaseListGet(auth, id)
	if resp == nil || resp.StatusCode != 200 {
		err_msg := cmd_utility.GetFailedMsg(resp, err, cmdPrefix)
		cmd.Println(err_msg)
		return
	}
	sub_sec := folderDirList(intf.(map[string]interface{})["results"].([]interface{}), fname)
	
	if len(sub_folder) > 0 || len(sub_sec) > 0 {
		cmd.Println("-----------")
		cmd.Println("Sub Entries")
		cmd.Println("-----------")
		folderSubPrint(cmd, sub_folder, "Folder")
		folderSubPrint(cmd, sub_sec, "Secret")
	}

}