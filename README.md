# Compile

You might need `Developer Command Prompt for VS` to run the `cl` command.

## Subscriber
`cl .\OurI-UE.cpp .\cryptlib.lib`

## Home Network
`cl .\OurI-HN.cpp .\cryptlib.lib`

## Service Network
`cl .\OurI-SN.cpp .\cryptlib.lib`

# Run
Start Home Network first, then Service Network, then Subscriber in different terminals.

## Home Network
`.\OurI-HN.exe`

## Service Network
`.\OurI-SN.exe`

## Subscriber
`.\OurI-UE.exe`
