"""
This is an annotator, an annotator is a special user that only has access to feeds. Every server would have annotator credentials in environment variables. 
Then when they log in they get annotator priviledges. Annotators have very long access tokens so they work without stopping.
Annotation engine picks texts and analyses the text. then uses the categorizer. Annotator in itself is an app. 
"""
