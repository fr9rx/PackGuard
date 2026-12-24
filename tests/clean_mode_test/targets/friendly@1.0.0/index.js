const labels = {
    save: 'Save the changes of this document',
    close: 'Close the window without asking again',
    print: 'Send the current page to the printer',
    export: 'Export the table as comma separated values',
    language: 'Choose the language of the menus and dialogs',
    zoom: 'Make the text larger or smaller on this screen',
    history: 'Show the last versions and who changed them'
};
module.exports = (name) => labels[name] || 'This label has no text yet';
