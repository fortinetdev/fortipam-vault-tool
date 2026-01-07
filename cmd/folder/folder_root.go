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

import(
	"strconv"
	"context"

	"fvault/cmd/utility"
	"fvault/api"
)

var cmdPrefix = ""

//returns secret ID and if args is in ID form
func GetFolderId(client *fpam_go.APIClient, auth context.Context, arg string) (int32, bool, error){
	is_id := false
	id := int32(0)

	i, err := strconv.Atoi(arg)
	if err == nil {
		is_id = true
		id = int32(i)
	}

	if !is_id {
		id, err = cmd_utility.GetId(*client, auth, arg, "folder")
		if err != nil {
			return id, is_id, err
		}
	}

	return id, is_id, nil
}

func GetFolderPostBody(parent_id int32, folder_name string) (interface{}, error) {
	post_body := &fpam_go.Body4{
		Id:                0,
		Name:              folder_name,
		ParentFolder:      parent_id,
		InheritPolicy:     "enable",
		InheritPermission: "enable",
		InheritFolderZtna: "enable",
		UserPermission:    []fpam_go.CmdbsecretfolderidUserpermission{},
		GroupPermission:   []fpam_go.CmdbsecretfolderidGrouppermission{},
	}
	var ret_body interface{}
	ret_body = &post_body
	return ret_body, nil
}