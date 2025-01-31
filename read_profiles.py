import csv


def read_profiles_from_csv(csv_filepath):
    profiles = []
    with open(csv_filepath, mode='r', newline='', encoding='utf-8') as file:
        reader = csv.DictReader(file)
        for row in reader:
            profiles.append({
                'sso_session': row['sso_session'],
                'profile_name': row['profile_name'],
                'account_id': row['account_id']
            })
    return profiles


def generate_basic_info(profile_info):
    return {
        'sso_session': profile_info['sso_session'],
        'profile_prefix': profile_info['profile_name'].split('-')[0],
        'profile_name': profile_info['profile_name'],
        'account_id': profile_info['account_id']
    }
