import argparse
import boto3
import os
from read_profiles import generate_basic_info, read_profiles_from_csv


parser = argparse.ArgumentParser(description='Get information about AWS infrastructure size.')
parser.add_argument('--input-file', default='workspace/aws-profiles.csv',
                    help='Input CSV file. Default: workspace/aws-profiles.csv')

args = parser.parse_args()

input_csv_filepath = os.path.expanduser(args.input_file)


def get_ec2_running_instances_count(ec2_client):
    total_instances = 0
    paginator = ec2_client.get_paginator('describe_instances')
    
    for page in paginator.paginate(
        Filters=[
            {
                'Name': 'instance-state-name',
                'Values': ['running']
            }
        ]
    ):
        total_instances += sum(
            len(reservation['Instances'])
            for reservation in page['Reservations']
        )
    
    return total_instances


def get_aws_infrastructure_size_information(profiles_file):
    profiles = read_profiles_from_csv(profiles_file)

    counts_by_profile = []
    for profile_info in profiles:
        session = boto3.Session(profile_name=profile_info['profile_name'])
        ec2_client = session.client('ec2')

        print(f"Scanning profile: {profile_info['profile_name']}")
        basic_info = generate_basic_info(profile_info)
        counts_by_profile.append({
            **basic_info,
            'ec2_running_instances': get_ec2_running_instances_count(ec2_client)
        })

    return counts_by_profile


if __name__ == "__main__":
    counts_by_profile = get_aws_infrastructure_size_information(input_csv_filepath)

    print()
    total_instances = 0
    for profile in counts_by_profile:
        print(f"{profile['profile_prefix']}: {profile['account_id']} ({profile['profile_name']})")
        print(f"Running instances: {profile['ec2_running_instances']}")
        total_instances += profile['ec2_running_instances']
    
    print()
    print(f"Total running instances across all accounts: {total_instances}")
