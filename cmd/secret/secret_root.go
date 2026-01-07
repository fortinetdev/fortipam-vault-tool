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
package secret_cmd

import (
	"strconv"
	"context"
	"strings"
	"fmt"

	"fvault/api"
	"fvault/cmd/utility"
)

var cmdPrefix = ""

//returns secret ID and if args is in ID form
func GetSecId(client *fpam_go.APIClient, auth context.Context, arg string) (int32, bool, error){
	is_id := false
	id := int32(0)

	i, err := strconv.Atoi(arg)
	if err == nil {
		is_id = true
		id = int32(i)
	}

	if !is_id {
		id, err = cmd_utility.GetId(*client, auth, arg, "secret")
		if err != nil {
			return id, is_id, err
		}
	}

	return id, is_id, nil
}

func SplitFieldArg(field string) (string, string, error){
	kv := strings.SplitN(field, "=", 2)
	if len(kv) != 2 {
		return "", "", fmt.Errorf("Update Failed: invalid field syntax")
	}
	return kv[0], kv[1], nil
}
