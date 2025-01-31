import argparse
import boto3
import os
from datetime import datetime, timedelta, timezone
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


def get_ec2_created_instances_count(cloudwatch_client):
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = cloudwatch_client.get_metric_statistics(
        Namespace='AWS/Usage',
        MetricName='CallCount',
        Dimensions=[
            {'Name': 'Type', 'Value': 'API'},
            {'Name': 'Resource', 'Value': 'RunInstances'},
            {'Name': 'Service', 'Value': 'EC2'},
            {'Name': 'Class', 'Value': 'None'}
        ],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Sum']
    )

    if not response['Datapoints']:
        return 0

    monthly_calls = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_calls) / len(monthly_calls), 2) if monthly_calls else 0


def get_aws_infrastructure_size_information(profiles_file):
    profiles = read_profiles_from_csv(profiles_file)

    counts_by_profile = []
    for profile_info in profiles:
        session = boto3.Session(profile_name=profile_info['profile_name'])
        ec2_client = session.client('ec2')
        cloudwatch_client = session.client('cloudwatch')

        print(f"Scanning profile: {profile_info['profile_name']}")
        basic_info = generate_basic_info(profile_info)
        counts_by_profile.append({
            **basic_info,
            'ec2_running_instances': get_ec2_running_instances_count(ec2_client),
            'ec2_created_instances': get_ec2_created_instances_count(cloudwatch_client)
        })

    return counts_by_profile


if __name__ == "__main__":
    counts_by_profile = get_aws_infrastructure_size_information(input_csv_filepath)

    print()
    total_ec2_running_instances = 0
    total_ec2_created_instances = 0
    for profile in counts_by_profile:
        print(f"{profile['profile_prefix']}: {profile['account_id']} ({profile['profile_name']})")
        print(f"EC2 running instances: {profile['ec2_running_instances']}")
        print(f"EC2 created instances: {profile['ec2_created_instances']}")
        print("-" * 50)
        total_ec2_running_instances += profile['ec2_running_instances']
        total_ec2_created_instances += profile['ec2_created_instances']

    print()
    print(f"Total EC2 running instances: {total_ec2_running_instances}")
    print(f"Total EC2 created instances: {round(total_ec2_created_instances, 2)}")
