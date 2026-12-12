def render_guides() -> str:
    """Top-level docstring.

    Covers `main`: any parse failure or console.log('x') prose
    # Markdown heading inside docstring
                        Twenty-four space indented example line
    """
    raw_doc = r"""
                        Twenty-four space raw docstring example
    """
    fmt_doc = f"""
                        Twenty-four space f-string docstring example
    """
    fr_doc = fr"""
                        Twenty-four space fr-string docstring example
    """
    single_doc = '''
                        Twenty-four space single-quote docstring example
    '''
    return raw_doc + fmt_doc + fr_doc + single_doc
