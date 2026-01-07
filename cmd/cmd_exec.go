package fvault_exec

import (
	"os"

	"fvault/cmd/root"
	"fvault/cmd/secret"
	"fvault/cmd/folder"
)

func Execute() {
	root := cmd.NewRoot()
	//commands under root
	login := cmd.NewLogin()
	read := cmd.NewRead()
	delete := cmd.NewDelete()
	write := cmd.NewWrite()
	//folder resource ops
	fld_del := folder_cmd.NewFolderDelete()
	fld_read := folder_cmd.NewFolderRead()
	fld_write := folder_cmd.NewFolderWrite()
	//secret resource ops
	sec_del := secret_cmd.NewSecretDelete()
	sec_read := secret_cmd.NewSecretRead()
	sec_write := secret_cmd.NewSecretWrite()

	//delete sub commands
	delete.AddCommand(fld_del)
	delete.AddCommand(sec_del)
	//read sub commands
	read.AddCommand(fld_read)
	read.AddCommand(sec_read)
	//write sub commands
	write.AddCommand(fld_write)
	write.AddCommand(sec_write)
	//root sub commands
	root.AddCommand(login)
	root.AddCommand(read)
	root.AddCommand(delete)
	root.AddCommand(write)

	root.SetOut(os.Stdout)
	cmd.Execute(root)
}