package client

// CS 161 Project 2

// Only the following imports are allowed! ANY additional imports
// may break the autograder!
// - bytes
// - encoding/hex
// - encoding/json
// - errors
// - fmt
// - github.com/cs161-staff/project2-userlib
// - github.com/google/uuid
// - strconv
// - strings

import (
	"encoding/json"

	userlib "github.com/cs161-staff/project2-userlib"
	"github.com/google/uuid"

	// hex.EncodeToString(...) is useful for converting []byte to string

	// Useful for string manipulation
	// "strings"

	// Useful for formatting strings (e.g. `fmt.Sprintf`).
	"fmt"

	// Useful for creating new error messages to return using errors.New("...")
	"errors"

	// Optional.
	_ "strconv"
)

// This serves two purposes: it shows you a few useful primitives,
// and suppresses warnings for imports not being used. It can be
// safely deleted!
func someUsefulThings() {

	// Creates a random UUID.
	randomUUID := uuid.New()

	// Prints the UUID as a string. %v prints the value in a default format.
	// See https://pkg.go.dev/fmt#hdr-Printing for all Golang format string flags.
	userlib.DebugMsg("Random UUID: %v", randomUUID.String())

	// Creates a UUID deterministically, from a sequence of bytes.
	hash := userlib.Hash([]byte("user-structs/alice"))
	deterministicUUID, err := uuid.FromBytes(hash[:16])
	if err != nil {
		// Normally, we would `return err` here. But, since this function doesn't return anything,
		// we can just panic to terminate execution. ALWAYS, ALWAYS, ALWAYS check for errors! Your
		// code should have hundreds of "if err != nil { return err }" statements by the end of this
		// project. You probably want to avoid using panic statements in your own code.
		panic(errors.New("An error occurred while generating a UUID: " + err.Error()))
	}
	userlib.DebugMsg("Deterministic UUID: %v", deterministicUUID.String())

	// Declares a Course struct type, creates an instance of it, and marshals it into JSON.
	type Course struct {
		name      string
		professor []byte
	}

	course := Course{"CS 161", []byte("Nicholas Weaver")}
	courseBytes, err := json.Marshal(course)
	if err != nil {
		panic(err)
	}

	userlib.DebugMsg("Struct: %v", course)
	userlib.DebugMsg("JSON Data: %v", courseBytes)

	// Generate a random private/public keypair.
	// The "_" indicates that we don't check for the error case here.
	var pk userlib.PKEEncKey
	var sk userlib.PKEDecKey
	pk, sk, _ = userlib.PKEKeyGen()
	userlib.DebugMsg("PKE Key Pair: (%v, %v)", pk, sk)

	// Here's an example of how to use HBKDF to generate a new key from an input key.
	// Tip: generate a new key everywhere you possibly can! It's easier to generate new keys on the fly
	// instead of trying to think about all of the ways a key reuse attack could be performed. It's also easier to
	// store one key and derive multiple keys from that one key, rather than
	originalKey := userlib.RandomBytes(16)
	derivedKey, err := userlib.HashKDF(originalKey, []byte("mac-key"))
	if err != nil {
		panic(err)
	}
	userlib.DebugMsg("Original Key: %v", originalKey)
	userlib.DebugMsg("Derived Key: %v", derivedKey)

	// A couple of tips on converting between string and []byte:
	// To convert from string to []byte, use []byte("some-string-here")
	// To convert from []byte to string for debugging, use fmt.Sprintf("hello world: %s", some_byte_arr).
	// To convert from []byte to string for use in a hashmap, use hex.EncodeToString(some_byte_arr).
	// When frequently converting between []byte and string, just marshal and unmarshal the data.
	//
	// Read more: https://go.dev/blog/strings

	// Here's an example of string interpolation!
	_ = fmt.Sprintf("%s_%d", "file", 1)
}

// This is the type definition for the User struct.
// A Go struct is like a Python or Java class - it can have attributes
// (e.g. like the Username attribute) and methods (e.g. like the StoreFile method below).
type User struct {
	Username string

	// You can add other attributes here if you want! But note that in order for attributes to
	// be included when this struct is serialized to/from JSON, they must be capitalized.
	// On the flipside, if you have an attribute that you want to be able to access from
	// this struct's methods, but you DON'T want that value to be included in the serialized value
	// of this struct that's stored in datastore, then you can use a "private" variable (e.g. one that
	// begins with a lowercase letter).
	DecryptionKey userlib.PKEDecKey
	SigningKey userlib.DSSignKey
	// PasswordHash []byte
	Password string
}

type StructWithHmac struct {
	Encrypted []byte
	Hmac []byte
}

// NOTE: The following methods have toy (insecure!) implementations.

func InitUser(username string, password string) (userdataptr *User, err error) {
	if len(username) == 0 {
		return nil, errors.New("Empty")
	}

	hash := userlib.Hash([]byte("user-structs/" + username))
	userStructUUID, err := uuid.FromBytes(hash[:16])
	// Check if user has been created before
	_, exists := userlib.DatastoreGet(userStructUUID)
	if exists {
		return nil, errors.New("Duplicate username")
	}

	var userdata User
	userdata.Username = username

	var ek userlib.PKEEncKey
	var dk userlib.PKEDecKey
	ek, dk, _ = userlib.PKEKeyGen()
	userdata.DecryptionKey = dk
	userlib.KeystoreSet("enc-key/" + username, ek)

	var sk userlib.DSSignKey
	var vk userlib.DSVerifyKey
	sk, vk, _ = userlib.DSKeyGen()
	userdata.SigningKey = sk
	userlib.KeystoreSet("verify-key/" + username, vk)

	var argonKey []byte
	argonKey = userlib.Argon2Key([]byte(password), []byte(username), 16)
	// var hashedPassword []byte
	// hashedPassword, _ = userlib.HMACEval(argonKey, []byte(password))
	// userdata.PasswordHash = hashedPassword
	userdata.Password = password

	marshal, _ := json.Marshal(userdata)
	encryptedData := userlib.SymEnc(argonKey, userlib.RandomBytes(16), marshal)
	hmacData, _ := userlib.HMACEval(argonKey, encryptedData)

	var datastoreStruct StructWithHmac
	datastoreStruct.Encrypted = encryptedData
	datastoreStruct.Hmac = hmacData

	contentBytes, err := json.Marshal(datastoreStruct)
	if err != nil {
		return nil, err
	}
	userlib.DatastoreSet(userStructUUID, contentBytes)
	return &userdata, nil
}

func GetUser(username string, password string) (userdataptr *User, err error) {
	hash := userlib.Hash([]byte("user-structs/" + username))
	userStructUUID, err := uuid.FromBytes(hash[:16])
	contentBytes, exists := userlib.DatastoreGet(userStructUUID)
	if !exists {
		return nil, errors.New("Does not exist")
	}

	var datastoreStruct StructWithHmac
	err = json.Unmarshal(contentBytes, &datastoreStruct)
	if err != nil {
		return nil, err
	}
	argonKey := userlib.Argon2Key([]byte(password), []byte(username), 16)
	decryptedData := userlib.SymDec(argonKey, datastoreStruct.Encrypted) // Same as "marshal" variable in InitUser
	hmacData, err := userlib.HMACEval(argonKey, datastoreStruct.Encrypted)
	if !userlib.HMACEqual(datastoreStruct.Hmac, hmacData) {
		return nil, errors.New("Incorrect HMAC")
	}

	var userdata User
	userdataptr = &userdata
	err = json.Unmarshal(decryptedData, userdataptr)
	if err != nil {
		return nil, err
	}
	return userdataptr, nil
}

type FilePointer struct {
	FileDataKey []byte
	FileDataUUID uuid.UUID
}

type FileData struct {
	Owner string
	FileTextUUIDs []uuid.UUID
	FileTextKeys []byte
	ShareMap []byte
}

type FileText struct {
	Text []byte
}

// Pass in the marshaled struct (as bytes), the encryption key, and UUID location
// Helper function will encrypt mac and store on the datastore
func EncryptHMACAndStore(marshal []byte, key []byte, location uuid.UUID) (err error) {
	encryptedData := userlib.SymEnc(key, userlib.RandomBytes(16), marshal)
	hmacData, _ := userlib.HMACEval(key, encryptedData)

	var datastoreStruct StructWithHmac
	datastoreStruct.Encrypted = encryptedData
	datastoreStruct.Hmac = hmacData

	contentBytes, err := json.Marshal(datastoreStruct)
	if err != nil {
		return err
	}
	userlib.DatastoreSet(location, contentBytes)
	return nil
}

func (userdata *User) StoreFile(filename string, content []byte) (err error) {
	// FilePointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	oldFilePointer, overwrite := userlib.DatastoreGet(filePointerUUID)
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	var filePointer FilePointer
	if overwrite {
		marshal, err := DecryptAndVerify(oldFilePointer, filePointerKey)
		if err != nil {
			return err
		}
		err = json.Unmarshal(marshal, &filePointer)
		if err != nil {
			return err
		}

		// Get file data
		marshal, exists := userlib.DatastoreGet(filePointer.FileDataUUID)
		if !exists {
			return errors.New("missing file data")
		}
		marshal, err = DecryptAndVerify(marshal, filePointer.FileDataKey)
		if err != nil {
			return err
		}
		var fileData FileData
		err = json.Unmarshal(marshal, &fileData)
		if err != nil {
			return err
		}
		var keyMap map[string][]byte
		err = json.Unmarshal(fileData.FileTextKeys, &keyMap)
		if err != nil {
			return err
		}
		encryptedKey := keyMap[userdata.Username]
		fileTextKey, err := userlib.PKEDec(userdata.DecryptionKey, encryptedKey)
		if err != nil {
			return err
		}
		fileTextUUID := uuid.New()
		fileData.FileTextUUIDs = []uuid.UUID{fileTextUUID}
		marshal, _ = json.Marshal(fileData)
		err = EncryptHMACAndStore(marshal, filePointer.FileDataKey, filePointer.FileDataUUID)
		if err != nil {
			return err
		}
	
		// FileText
		var fileText FileText
		fileText.Text = content
		marshal, _ = json.Marshal(fileText)
		err = EncryptHMACAndStore(marshal, fileTextKey, fileTextUUID)
		if err != nil {
			return err
		}
		return nil
	}
	filePointer.FileDataUUID = uuid.New()
	filePointer.FileDataKey = userlib.RandomBytes(16)
	marshal, _  := json.Marshal(filePointer)
	err = EncryptHMACAndStore(marshal, filePointerKey, filePointerUUID)
	if err != nil {
		return err
	}

	// FileData
	var fileData FileData
	fileData.Owner = userdata.Username
	// Generate random UUID for FileText
	fileTextUUID := uuid.New()
	fileData.FileTextUUIDs = []uuid.UUID{fileTextUUID}
	// Generate random key for symmetric encryption of file text
	fileTextKey := userlib.RandomBytes(16)
	fileTextKeysMap := make(map[string][]byte)
	publicKey, exists := userlib.KeystoreGet("enc-key/" + userdata.Username)
	if !exists {
		return errors.New("Missing public key")
	}
	encryptedKey, err := userlib.PKEEnc(publicKey, fileTextKey)
	if err != nil {
		return err
	}
	fileTextKeysMap[userdata.Username] = encryptedKey
	marshal, _ = json.Marshal(fileTextKeysMap)
	fileData.FileTextKeys = marshal
	// Set up share map
	shareMap := make(map[string]string)
	shareMap[userdata.Username] = ""
	marshal, _ = json.Marshal(shareMap)
	fileData.ShareMap = marshal
	marshal, _ = json.Marshal(fileData)
	err = EncryptHMACAndStore(marshal, filePointer.FileDataKey, filePointer.FileDataUUID)
	if err != nil {
		return err
	}

	// FileText
	var fileText FileText
	fileText.Text = content
	marshal, _ = json.Marshal(fileText)
	err = EncryptHMACAndStore(marshal, fileTextKey, fileTextUUID)
	if err != nil {
		return err
	}

	return
}

func DecryptAndVerify(encrypted []byte, key []byte) (decrypted []byte, err error) {
	var datastoreStruct StructWithHmac
	err = json.Unmarshal(encrypted, &datastoreStruct)
	if err != nil {
		return nil, err
	}

	decryptedData := userlib.SymDec(key, datastoreStruct.Encrypted) // Same as "marshal" variable in InitUser
	hmacData, err := userlib.HMACEval(key, datastoreStruct.Encrypted)
	if !userlib.HMACEqual(datastoreStruct.Hmac, hmacData) {
		return nil, errors.New("Incorrect HMAC")
	}
	return decryptedData, nil
}

func (userdata *User) AppendToFile(filename string, content []byte) error {
	// Get file pointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	if err != nil {
		return err
	}
	marshal, exists := userlib.DatastoreGet(filePointerUUID)
	if !exists {
		return errors.New("missing file pointer")
	}
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	marshal, err = DecryptAndVerify(marshal, filePointerKey)
	if err != nil {
		return err
	}
	var filePointer FilePointer
	err = json.Unmarshal(marshal, &filePointer)
	if err != nil {
		return err
	}

	// Get file data
	marshal, exists = userlib.DatastoreGet(filePointer.FileDataUUID)
	if !exists {
		return errors.New("missing file data")
	}
	marshal, err = DecryptAndVerify(marshal, filePointer.FileDataKey)
	if err != nil {
		return err
	}
	var fileData FileData
	err = json.Unmarshal(marshal, &fileData)
	if err != nil {
		return err
	}
	var keyMap map[string][]byte
	err = json.Unmarshal(fileData.FileTextKeys, &keyMap)
	if err != nil {
		return err
	}
	encryptedKey := keyMap[userdata.Username]
	fileTextKey, err := userlib.PKEDec(userdata.DecryptionKey, encryptedKey)
	if err != nil {
		return err
	}
	appendUUID := uuid.New()
	fileData.FileTextUUIDs = append(fileData.FileTextUUIDs, appendUUID)
	marshal, _ = json.Marshal(fileData)
	err = EncryptHMACAndStore(marshal, filePointer.FileDataKey, filePointer.FileDataUUID)
	if err != nil {
		return err
	}

	// Add new file text
	var fileText FileText
	fileText.Text = content
	marshal, _ = json.Marshal(fileText)
	err = EncryptHMACAndStore(marshal, fileTextKey, appendUUID)
	if err != nil {
		return err
	}
	return nil
}

func (userdata *User) LoadFile(filename string) (content []byte, err error) {
	// Get file pointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	if err != nil {
		return nil, err
	}
	marshal, exists := userlib.DatastoreGet(filePointerUUID)
	if !exists {
		return nil, errors.New("missing file pointer")
	}
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	marshal, err = DecryptAndVerify(marshal, filePointerKey)
	if err != nil {
		return nil, err
	}
	var filePointer FilePointer
	err = json.Unmarshal(marshal, &filePointer)
	if err != nil {
		return nil, err
	}

	// Get file data
	marshal, exists = userlib.DatastoreGet(filePointer.FileDataUUID)
	if !exists {
		return nil, errors.New("missing file data")
	}
	marshal, err = DecryptAndVerify(marshal, filePointer.FileDataKey)
	if err != nil {
		return nil, err
	}
	var fileData FileData
	err = json.Unmarshal(marshal, &fileData)
	if err != nil {
		return nil, err
	}
	var keyMap map[string][]byte
	err = json.Unmarshal(fileData.FileTextKeys, &keyMap)
	if err != nil {
		return nil, err
	}
	encryptedKey := keyMap[userdata.Username]
	fileTextKey, err := userlib.PKEDec(userdata.DecryptionKey, encryptedKey)
	if err != nil {
		return nil, err
	}

	// Read all file texts
	for _, fileTextUUID := range fileData.FileTextUUIDs {
		var fileText FileText
		marshal, exists = userlib.DatastoreGet(fileTextUUID)
		if !exists {
			return nil, errors.New("Missing file text")
		}
		decrypted, err := DecryptAndVerify(marshal, fileTextKey)
		if err != nil {
			return nil, errors.New("Could not decrypt file text")
		}
		err = json.Unmarshal(decrypted, &fileText)
		if err != nil {
			return nil, errors.New("Could not unmarshal file text")
		}
		content = append(content, fileText.Text...)
	}
	return content, nil
}

type Invitation struct {
	FileDataKey []byte // encrypted
	FileDataUUID uuid.UUID
	Signature []byte // signature of key
}

func (userdata *User) CreateInvitation(filename string, recipientUsername string) (
	invitationPtr uuid.UUID, err error) {
	// Get file pointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	if err != nil {
		return invitationPtr, err
	}
	marshal, exists := userlib.DatastoreGet(filePointerUUID)
	if !exists {
		return invitationPtr, errors.New("missing file pointer")
	}
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	marshal, err = DecryptAndVerify(marshal, filePointerKey)
	if err != nil {
		return invitationPtr, err
	}
	var filePointer FilePointer
	err = json.Unmarshal(marshal, &filePointer)
	if err != nil {
		return invitationPtr, err
	}

	// Get file data
	marshal, exists = userlib.DatastoreGet(filePointer.FileDataUUID)
	if !exists {
		return invitationPtr, errors.New("missing file data")
	}
	marshal, err = DecryptAndVerify(marshal, filePointer.FileDataKey)
	if err != nil {
		return invitationPtr, err
	}
	var fileData FileData
	err = json.Unmarshal(marshal, &fileData)
	if err != nil {
		return invitationPtr, err
	}
	var keyMap map[string][]byte
	err = json.Unmarshal(fileData.FileTextKeys, &keyMap)
	if err != nil {
		return invitationPtr, err
	}
	encryptedKey := keyMap[userdata.Username]
	fileTextKey, err := userlib.PKEDec(userdata.DecryptionKey, encryptedKey)
	if err != nil {
		return invitationPtr, err
	}
	// Encrypt key for new user
	publicKey, exists := userlib.KeystoreGet("enc-key/" + recipientUsername)
	encryptedKey, err = userlib.PKEEnc(publicKey, fileTextKey)
	if err != nil {
		return invitationPtr, err
	}
	keyMap[recipientUsername] = encryptedKey
	fileData.FileTextKeys, err = json.Marshal(keyMap)
	// Update share map
	var shareMap map[string]string
	err = json.Unmarshal(fileData.ShareMap, &shareMap)
	shareMap[recipientUsername] = userdata.Username
	fileData.ShareMap, _ = json.Marshal(shareMap)
	marshal, _ = json.Marshal(fileData)
	err = EncryptHMACAndStore(marshal, filePointer.FileDataKey, filePointer.FileDataUUID)
	if err != nil {
		return invitationPtr, err
	}

	// Store invitation in random place
	var invite Invitation
	invite.FileDataUUID = filePointer.FileDataUUID
	invite.FileDataKey, err = userlib.PKEEnc(publicKey, filePointer.FileDataKey)
	if err != nil {
		return invitationPtr, err
	}
	invite.Signature, err = userlib.DSSign(userdata.SigningKey, invite.FileDataKey)
	if err != nil {
		return invitationPtr, err
	}
	invitationPtr = uuid.New()
	marshal, _ = json.Marshal(invite)
	userlib.DatastoreSet(invitationPtr, marshal)
	return invitationPtr, nil
}

func (userdata *User) AcceptInvitation(senderUsername string, invitationPtr uuid.UUID, filename string) error {
	invitation, exists := userlib.DatastoreGet(invitationPtr)
	if !exists {
		return errors.New("Missing invitation")
	}
	var invite Invitation
	err := json.Unmarshal(invitation, &invite)

	// Verify
	verifyKey, exists := userlib.KeystoreGet("verify-key/" + senderUsername)
	if !exists {
		return errors.New("Missing verify key")
	}
	err = userlib.DSVerify(verifyKey, invite.FileDataKey, invite.Signature)
	if err != nil {
		return err
	}

	// Decrypt invitation
	decryptedKey, err := userlib.PKEDec(userdata.DecryptionKey, invite.FileDataKey)
	if err != nil {
		return err
	}

	// FilePointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	_, exists = userlib.DatastoreGet(filePointerUUID)
	if exists {
		return errors.New("Already have file")
	}
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	var filePointer FilePointer
	filePointer.FileDataUUID = invite.FileDataUUID
	filePointer.FileDataKey = decryptedKey
	marshal, _  := json.Marshal(filePointer)
	err = EncryptHMACAndStore(marshal, filePointerKey, filePointerUUID)
	if err != nil {
		return err
	}
	_, err = userdata.LoadFile(filename)
	if err != nil {
		return err
	}
	return nil

}

func (userdata *User) RevokeAccess(filename string, recipientUsername string) error {
	// Get file pointer
	filePointerUUID, err := uuid.FromBytes(userlib.Hash([]byte("file-pointer/" + filename + "/" + userdata.Username))[:16])
	if err != nil {
		return err
	}
	marshal, exists := userlib.DatastoreGet(filePointerUUID)
	if !exists {
		return errors.New("missing file pointer")
	}
	argonKey := userlib.Argon2Key([]byte(userdata.Password), []byte(userdata.Username), 16)
	filePointerKey, _ := userlib.HashKDF(argonKey, []byte(filename))
	filePointerKey = filePointerKey[:16]
	marshal, err = DecryptAndVerify(marshal, filePointerKey)
	if err != nil {
		return err
	}
	var filePointer FilePointer
	err = json.Unmarshal(marshal, &filePointer)
	if err != nil {
		return err
	}

	// Get file data
	marshal, exists = userlib.DatastoreGet(filePointer.FileDataUUID)
	if !exists {
		return errors.New("missing file data")
	}
	marshal, err = DecryptAndVerify(marshal, filePointer.FileDataKey)
	if err != nil {
		return err
	}

	var fileData FileData
	err = json.Unmarshal(marshal, &fileData)
	if err != nil {
		return err
	}
	var keyMap map[string][]byte
	err = json.Unmarshal(fileData.FileTextKeys, &keyMap)
	if err != nil {
		return err
	}
	encryptedKey := keyMap[userdata.Username]
	firstFileTextKey, err := userlib.PKEDec(userdata.DecryptionKey, encryptedKey)
	if err != nil {
		return err
	}
	newFileTextKey := userlib.RandomBytes(16)

	// Check who to revoke access
	var shareMap map[string]string
	err = json.Unmarshal(fileData.ShareMap, &shareMap)
	if err != nil {
		return err
	}
	_, ok := shareMap[recipientUsername]
	if !ok {
		return errors.New("Did not share")
	}
	toRevoke := []string{recipientUsername}
	queue := []string{recipientUsername}
	for len(queue) > 0 {
		temp := queue[0]
		
		for username, sharer := range shareMap {
			if sharer == temp {
				toRevoke = append(toRevoke, username)
				queue = append(queue, username)
			}
		}
		queue = queue[1:]
	}
	for _, username := range toRevoke {
		delete(shareMap, username)
		delete(keyMap, username)
	}
	fileData.ShareMap, err = json.Marshal(shareMap)
	if err != nil {
		return err
	}

	// Encrypt the new key
	for username, _ := range keyMap {
		publicKey, exists := userlib.KeystoreGet("enc-key/" + username)
		if !exists {
			return errors.New("No public key")
		}
		keyMap[username], err = userlib.PKEEnc(publicKey, newFileTextKey)
	}
	fileData.FileTextKeys, err = json.Marshal(keyMap)
	if err != nil {
		return err
	}
	marshal, _  = json.Marshal(fileData)
	err = EncryptHMACAndStore(marshal, filePointer.FileDataKey, filePointer.FileDataUUID)
	// Encrypt the texts
	for _, fileTextUUID := range fileData.FileTextUUIDs {
		marshal, exists = userlib.DatastoreGet(fileTextUUID)
		if !exists {
			return errors.New("Missing file text")
		}
		decrypted, err := DecryptAndVerify(marshal, firstFileTextKey)
		if err != nil {
			return errors.New("Could not decrypt file text")
		}
		err = EncryptHMACAndStore(decrypted, newFileTextKey, fileTextUUID)
		if err != nil {
			return err
		}
	}

	return nil
}
