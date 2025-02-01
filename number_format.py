def format_number(number):
    if number == 0:
        return "0"
    
    magnitude = 0
    while abs(number) >= 1000:
        magnitude += 1
        number /= 1000.0
    
    # Add decimal places if we've divided
    return f"{number:,.1f}{['', 'k', 'M', 'G', 'T', 'P', 'E'][magnitude]}" if magnitude > 0 else f"{number:,.0f}"


def format_bytes(bytes):
    if bytes == 0:
        return "0 B"
    
    units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
    exp = 0
    
    while bytes >= 1024 and exp < len(units) - 1:
        exp += 1
        bytes /= 1024.0
    
    return f"{bytes:,.1f} {units[exp]}"
